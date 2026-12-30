//! Encrypted-at-rest local vault for sensitive node state, messages, keys, and blob chunks.
//!
//! All data written through [`Vault`] is encrypted with `CHACHA20_POLY1305` using a fresh random
//! 96-bit nonce per write and domain-separated Additional Authenticated Data (AAD). Writes are
//! crash-safe (temp file + `sync_all()` + mode `0600` + atomic `rename()`), and Unix directory and
//! file permissions are enforced to `0700` and `0600` respectively.

mod error;
mod fs_util;

pub use error::{Result, VaultError};

use std::fmt;
use std::fs;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::pbkdf2;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const VAULT_META_FILE: &str = "vault.meta";
const DEVICE_KEY_FILE: &str = "device.key";
const NS_DIR: &str = "ns";
const BLOBS_DIR: &str = "blobs";

const META_VERSION: u32 = 1;
const PBKDF2_ITERATIONS: u32 = 310_000;
const MIN_PBKDF2_ITERATIONS: u32 = 100_000;
const SENTINEL_PLAINTEXT: &[u8] = b"iroh-vault-sentinel-v1";

const RECORD_MAGIC: &[u8; 4] = b"IVLT";
const RECORD_VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const SALT_LEN: usize = 32;

const MODE_PASSPHRASE: &str = "passphrase";
const MODE_AUTO: &str = "auto";

#[derive(Debug, Serialize, Deserialize)]
struct VaultMeta {
    version: u32,
    mode: String,
    kdf: String,
    iterations: u32,
    salt_b64: String,
    sentinel_nonce_b64: String,
    sentinel_ct_b64: String,
}

/// Encrypted-at-rest local storage backed by a `0700` directory.
pub struct Vault {
    root: PathBuf,
    master_key: Zeroizing<[u8; KEY_LEN]>,
}

impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vault")
            .field("root", &self.root)
            .field("master_key", &"[REDACTED]")
            .finish()
    }
}

impl Vault {
    /// Open or initialize a passphrase-protected vault at `dir`.
    ///
    /// Uses `PBKDF2-HMAC-SHA256` with 310,000 iterations and a random 32-byte salt stored alongside
    /// an encrypted sentinel in `vault.meta`. Opening an existing vault with the wrong passphrase
    /// immediately returns [`VaultError::InvalidPassphrase`].
    pub fn open_with_passphrase(dir: impl AsRef<Path>, passphrase: &str) -> Result<Self> {
        let root = dir.as_ref().to_path_buf();
        fs_util::ensure_secure_dir(&root)?;
        fs_util::ensure_secure_dir(&root.join(NS_DIR))?;
        fs_util::ensure_secure_dir(&root.join(BLOBS_DIR))?;

        let meta_path = root.join(VAULT_META_FILE);
        if let Some(meta_bytes) = fs_util::read_secure_file(&meta_path)? {
            fs_util::enforce_file_mode(&meta_path)?;
            let meta: VaultMeta = serde_json::from_slice(&meta_bytes)
                .map_err(|e| VaultError::CorruptData(format!("invalid vault.meta: {e}")))?;
            if meta.version != META_VERSION {
                return Err(VaultError::CorruptData(format!(
                    "unsupported vault version {}",
                    meta.version
                )));
            }
            if meta.mode != MODE_PASSPHRASE {
                return Err(VaultError::ModeMismatch {
                    expected: MODE_PASSPHRASE.to_string(),
                    actual: meta.mode,
                });
            }
            if meta.iterations < MIN_PBKDF2_ITERATIONS {
                return Err(VaultError::CorruptData(format!(
                    "PBKDF2 iterations {} below minimum {}",
                    meta.iterations, MIN_PBKDF2_ITERATIONS
                )));
            }

            let salt = decode_fixed::<SALT_LEN>(&meta.salt_b64, "salt")?;
            let nonce = decode_fixed::<NONCE_LEN>(&meta.sentinel_nonce_b64, "sentinel_nonce")?;
            let ct = BASE64
                .decode(&meta.sentinel_ct_b64)
                .map_err(|e| VaultError::CorruptData(format!("invalid sentinel_ct: {e}")))?;

            let master_key = derive_passphrase_key(passphrase, &salt, meta.iterations)?;
            let aad = meta_aad(MODE_PASSPHRASE, &salt);
            let pt = aead_open(&master_key, &nonce, &aad, &ct)
                .map_err(|_| VaultError::InvalidPassphrase)?;
            if pt.as_slice() != SENTINEL_PLAINTEXT {
                return Err(VaultError::InvalidPassphrase);
            }

            Ok(Self { root, master_key })
        } else {
            let salt = random_bytes::<SALT_LEN>()?;
            let master_key = derive_passphrase_key(passphrase, &salt, PBKDF2_ITERATIONS)?;
            let aad = meta_aad(MODE_PASSPHRASE, &salt);
            let (nonce, ct) = aead_seal(&master_key, &aad, SENTINEL_PLAINTEXT)?;

            let meta = VaultMeta {
                version: META_VERSION,
                mode: MODE_PASSPHRASE.to_string(),
                kdf: "pbkdf2-hmac-sha256".to_string(),
                iterations: PBKDF2_ITERATIONS,
                salt_b64: BASE64.encode(salt),
                sentinel_nonce_b64: BASE64.encode(nonce),
                sentinel_ct_b64: BASE64.encode(ct),
            };
            let meta_bytes = serde_json::to_vec_pretty(&meta)
                .map_err(|e| VaultError::Serialization(e.to_string()))?;
            fs_util::atomic_write_file(&meta_path, &meta_bytes)?;

            Ok(Self { root, master_key })
        }
    }

    /// Open or initialize an unattended/daemon vault at `dir`.
    ///
    /// Loads or generates a mode-`0600` 32-byte random device keyfile (`device.key`) wrapped in
    /// `Zeroizing<[u8; 32]>` and verifies the encrypted sentinel in `vault.meta`.
    pub fn open_auto(dir: impl AsRef<Path>) -> Result<Self> {
        let root = dir.as_ref().to_path_buf();
        fs_util::ensure_secure_dir(&root)?;
        fs_util::ensure_secure_dir(&root.join(NS_DIR))?;
        fs_util::ensure_secure_dir(&root.join(BLOBS_DIR))?;

        let meta_path = root.join(VAULT_META_FILE);
        let key_path = root.join(DEVICE_KEY_FILE);

        if let Some(meta_bytes) = fs_util::read_secure_file(&meta_path)? {
            fs_util::enforce_file_mode(&meta_path)?;
            let meta: VaultMeta = serde_json::from_slice(&meta_bytes)
                .map_err(|e| VaultError::CorruptData(format!("invalid vault.meta: {e}")))?;
            if meta.version != META_VERSION {
                return Err(VaultError::CorruptData(format!(
                    "unsupported vault version {}",
                    meta.version
                )));
            }
            if meta.mode != MODE_AUTO {
                return Err(VaultError::ModeMismatch {
                    expected: MODE_AUTO.to_string(),
                    actual: meta.mode,
                });
            }

            let raw_key = fs_util::read_secure_file(&key_path)?
                .ok_or(VaultError::InvalidPassphrase)?;
            fs_util::enforce_file_mode(&key_path)?;
            if raw_key.len() != KEY_LEN {
                return Err(VaultError::CorruptData(format!(
                    "device.key has invalid length {}",
                    raw_key.len()
                )));
            }
            let mut device_key = Zeroizing::new([0u8; KEY_LEN]);
            device_key.copy_from_slice(&raw_key);

            let salt = decode_fixed::<SALT_LEN>(&meta.salt_b64, "salt")?;
            let nonce = decode_fixed::<NONCE_LEN>(&meta.sentinel_nonce_b64, "sentinel_nonce")?;
            let ct = BASE64
                .decode(&meta.sentinel_ct_b64)
                .map_err(|e| VaultError::CorruptData(format!("invalid sentinel_ct: {e}")))?;

            let master_key = derive_auto_key(&device_key, &salt);
            let aad = meta_aad(MODE_AUTO, &salt);
            let pt = aead_open(&master_key, &nonce, &aad, &ct)
                .map_err(|_| VaultError::InvalidPassphrase)?;
            if pt.as_slice() != SENTINEL_PLAINTEXT {
                return Err(VaultError::InvalidPassphrase);
            }

            Ok(Self { root, master_key })
        } else {
            let device_key = if let Some(existing) = fs_util::read_secure_file(&key_path)? {
                fs_util::enforce_file_mode(&key_path)?;
                if existing.len() != KEY_LEN {
                    return Err(VaultError::CorruptData(format!(
                        "device.key has invalid length {}",
                        existing.len()
                    )));
                }
                let mut dk = Zeroizing::new([0u8; KEY_LEN]);
                dk.copy_from_slice(&existing);
                dk
            } else {
                let dk = Zeroizing::new(random_bytes::<KEY_LEN>()?);
                fs_util::atomic_write_file(&key_path, &*dk)?;
                dk
            };

            let salt = random_bytes::<SALT_LEN>()?;
            let master_key = derive_auto_key(&device_key, &salt);
            let aad = meta_aad(MODE_AUTO, &salt);
            let (nonce, ct) = aead_seal(&master_key, &aad, SENTINEL_PLAINTEXT)?;

            let meta = VaultMeta {
                version: META_VERSION,
                mode: MODE_AUTO.to_string(),
                kdf: "device-keyfile-blake3".to_string(),
                iterations: 0,
                salt_b64: BASE64.encode(salt),
                sentinel_nonce_b64: BASE64.encode(nonce),
                sentinel_ct_b64: BASE64.encode(ct),
            };
            let meta_bytes = serde_json::to_vec_pretty(&meta)
                .map_err(|e| VaultError::Serialization(e.to_string()))?;
            fs_util::atomic_write_file(&meta_path, &meta_bytes)?;

            Ok(Self { root, master_key })
        }
    }

    /// Return the root directory path of this vault.
    pub fn root_dir(&self) -> &Path {
        &self.root
    }

    /// Encrypt and atomically store `plaintext` under `(namespace, key)`.
    pub fn put_bytes(&self, namespace: &str, key: &str, plaintext: &[u8]) -> Result<()> {
        validate_namespace(namespace)?;
        validate_key(key)?;

        let ns_dir = self.root.join(NS_DIR).join(namespace);
        fs_util::ensure_secure_dir(&ns_dir)?;

        let file_id = record_file_id(namespace, key);
        let dest = ns_dir.join(format!("{file_id}.enc"));

        // Store the key name inside the authenticated plaintext so key names are hidden on disk
        // and `list_keys` can recover exact original keys safely.
        let key_bytes = key.as_bytes();
        let key_len = u32::try_from(key_bytes.len())
            .map_err(|_| VaultError::InvalidName("key too long".to_string()))?;
        let mut inner = Vec::with_capacity(4 + key_bytes.len() + plaintext.len());
        inner.extend_from_slice(&key_len.to_be_bytes());
        inner.extend_from_slice(key_bytes);
        inner.extend_from_slice(plaintext);

        let aad = record_aad(namespace, &file_id);
        let encoded = self.seal_frame(&aad, &inner)?;
        fs_util::atomic_write_file(&dest, &encoded)
    }

    /// Read and decrypt the record at `(namespace, key)`.
    /// Returns `Ok(None)` if the record does not exist.
    pub fn get_bytes(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>> {
        validate_namespace(namespace)?;
        validate_key(key)?;

        let file_id = record_file_id(namespace, key);
        let path = self.root.join(NS_DIR).join(namespace).join(format!("{file_id}.enc"));
        let Some(raw) = fs_util::read_secure_file(&path)? else {
            return Ok(None);
        };

        let aad = record_aad(namespace, &file_id);
        let inner = self.open_frame(&aad, &raw)?;
        let (stored_key, value) = split_record_inner(&inner)?;
        if stored_key != key {
            return Err(VaultError::Tampered);
        }
        Ok(Some(value))
    }

    /// Delete the record at `(namespace, key)`.
    /// Returns `Ok(true)` if the record existed and was removed, or `Ok(false)` if not found.
    pub fn delete(&self, namespace: &str, key: &str) -> Result<bool> {
        validate_namespace(namespace)?;
        validate_key(key)?;

        let file_id = record_file_id(namespace, key);
        let path = self.root.join(NS_DIR).join(namespace).join(format!("{file_id}.enc"));
        fs_util::remove_secure_file(&path)
    }

    /// Return all keys currently stored in `namespace`, sorted lexicographically.
    pub fn list_keys(&self, namespace: &str) -> Result<Vec<String>> {
        validate_namespace(namespace)?;

        let ns_dir = self.root.join(NS_DIR).join(namespace);
        let Some(meta) = fs_util::check_not_symlink(&ns_dir)? else {
            return Ok(Vec::new());
        };
        if !meta.is_dir() {
            return Err(VaultError::CorruptData(format!(
                "namespace path is not a directory: {}",
                ns_dir.display()
            )));
        }

        let mut keys = Vec::new();
        for entry in fs::read_dir(&ns_dir)? {
            let entry = entry?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with(".tmp.") {
                continue;
            }
            let Some(file_id) = name.strip_suffix(".enc") else {
                continue;
            };

            let Some(raw) = fs_util::read_secure_file(&path)? else {
                continue;
            };
            let aad = record_aad(namespace, file_id);
            let inner = self.open_frame(&aad, &raw)?;
            let (stored_key, _) = split_record_inner(&inner)?;
            if record_file_id(namespace, &stored_key) != file_id {
                return Err(VaultError::Tampered);
            }
            keys.push(stored_key);
        }

        keys.sort();
        Ok(keys)
    }

    /// Serialize `value` as JSON and store it encrypted under `(namespace, key)`.
    pub fn put_json<T: Serialize>(&self, namespace: &str, key: &str, value: &T) -> Result<()> {
        let json = serde_json::to_vec(value)
            .map_err(|e| VaultError::Serialization(e.to_string()))?;
        self.put_bytes(namespace, key, &json)
    }

    /// Load, decrypt, and deserialize a JSON record at `(namespace, key)`.
    pub fn get_json<T: DeserializeOwned>(
        &self,
        namespace: &str,
        key: &str,
    ) -> Result<Option<T>> {
        let Some(bytes) = self.get_bytes(namespace, key)? else {
            return Ok(None);
        };
        let value = serde_json::from_slice(&bytes)
            .map_err(|e| VaultError::Serialization(e.to_string()))?;
        Ok(Some(value))
    }

    /// Encrypt and atomically store a blob chunk at `(blob_id, chunk_index)`.
    pub fn put_blob_chunk(&self, blob_id: &str, chunk_index: u64, bytes: &[u8]) -> Result<()> {
        validate_key(blob_id)?;
        let blob_dir_name = blob_dir_id(blob_id);
        let blob_dir = self.root.join(BLOBS_DIR).join(&blob_dir_name);
        fs_util::ensure_secure_dir(&blob_dir)?;

        let dest = blob_dir.join(format!("{chunk_index:016x}.blk"));
        let aad = blob_aad(blob_id, chunk_index);
        let encoded = self.seal_frame(&aad, bytes)?;
        fs_util::atomic_write_file(&dest, &encoded)
    }

    /// Read and decrypt a blob chunk at `(blob_id, chunk_index)`.
    pub fn get_blob_chunk(&self, blob_id: &str, chunk_index: u64) -> Result<Option<Vec<u8>>> {
        validate_key(blob_id)?;
        let blob_dir_name = blob_dir_id(blob_id);
        let path = self
            .root
            .join(BLOBS_DIR)
            .join(&blob_dir_name)
            .join(format!("{chunk_index:016x}.blk"));
        let Some(raw) = fs_util::read_secure_file(&path)? else {
            return Ok(None);
        };
        let aad = blob_aad(blob_id, chunk_index);
        let pt = self.open_frame(&aad, &raw)?;
        Ok(Some(pt))
    }

    /// Delete all chunks for `blob_id`. Returns the number of chunks deleted.
    pub fn delete_blob(&self, blob_id: &str) -> Result<usize> {
        validate_key(blob_id)?;
        let blob_dir = self.root.join(BLOBS_DIR).join(blob_dir_id(blob_id));
        let Some(meta) = fs_util::check_not_symlink(&blob_dir)? else {
            return Ok(0);
        };
        if !meta.is_dir() {
            return Err(VaultError::CorruptData(format!(
                "blob path is not a directory: {}",
                blob_dir.display()
            )));
        }

        let mut removed = 0usize;
        for entry in fs::read_dir(&blob_dir)? {
            let entry = entry?;
            let path = entry.path();
            if fs_util::remove_secure_file(&path)? {
                removed += 1;
            }
        }
        let _ = fs::remove_dir(&blob_dir);
        Ok(removed)
    }

    /// List sorted chunk indices stored for `blob_id`.
    pub fn list_blob_chunks(&self, blob_id: &str) -> Result<Vec<u64>> {
        validate_key(blob_id)?;
        let blob_dir = self.root.join(BLOBS_DIR).join(blob_dir_id(blob_id));
        let Some(meta) = fs_util::check_not_symlink(&blob_dir)? else {
            return Ok(Vec::new());
        };
        if !meta.is_dir() {
            return Err(VaultError::CorruptData(format!(
                "blob path is not a directory: {}",
                blob_dir.display()
            )));
        }

        let mut indices = Vec::new();
        for entry in fs::read_dir(&blob_dir)? {
            let entry = entry?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(hex_idx) = name.strip_suffix(".blk") else {
                continue;
            };
            if let Ok(idx) = u64::from_str_radix(hex_idx, 16) {
                indices.push(idx);
            }
        }
        indices.sort_unstable();
        Ok(indices)
    }

    fn seal_frame(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let (nonce, ciphertext) = aead_seal(&self.master_key, aad, plaintext)?;
        let mut out = Vec::with_capacity(4 + 1 + NONCE_LEN + ciphertext.len());
        out.extend_from_slice(RECORD_MAGIC);
        out.push(RECORD_VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    fn open_frame(&self, aad: &[u8], raw: &[u8]) -> Result<Vec<u8>> {
        let header_len = 4 + 1 + NONCE_LEN;
        if raw.len() < header_len + CHACHA20_POLY1305.tag_len() {
            return Err(VaultError::Tampered);
        }
        if &raw[..4] != RECORD_MAGIC {
            return Err(VaultError::CorruptData("bad record magic".to_string()));
        }
        if raw[4] != RECORD_VERSION {
            return Err(VaultError::CorruptData(format!(
                "unsupported record version {}",
                raw[4]
            )));
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&raw[5..header_len]);
        aead_open(&self.master_key, &nonce, aad, &raw[header_len..])
    }
}

fn validate_namespace(namespace: &str) -> Result<()> {
    if namespace.is_empty() || namespace.len() > 64 {
        return Err(VaultError::InvalidName(
            "namespace must be 1..=64 characters".to_string(),
        ));
    }
    if !namespace
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(VaultError::InvalidName(format!(
            "namespace '{namespace}' contains disallowed characters"
        )));
    }
    Ok(())
}

fn validate_key(key: &str) -> Result<()> {
    if key.is_empty() || key.len() > 1024 {
        return Err(VaultError::InvalidName(
            "key must be 1..=1024 bytes".to_string(),
        ));
    }
    if key.bytes().any(|b| b == 0) {
        return Err(VaultError::InvalidName(
            "key must not contain NUL bytes".to_string(),
        ));
    }
    Ok(())
}

fn record_file_id(namespace: &str, key: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"iroh-vault/v1/file-id\0");
    hasher.update(namespace.as_bytes());
    hasher.update(b"\0");
    hasher.update(key.as_bytes());
    hasher.finalize().to_hex().to_string()
}

fn blob_dir_id(blob_id: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"iroh-vault/v1/blob-id\0");
    hasher.update(blob_id.as_bytes());
    hasher.finalize().to_hex().to_string()
}

fn record_aad(namespace: &str, file_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(24 + namespace.len() + file_id.len());
    aad.extend_from_slice(b"iroh-vault/v1/record\0");
    aad.extend_from_slice(namespace.as_bytes());
    aad.push(0);
    aad.extend_from_slice(file_id.as_bytes());
    aad
}

fn blob_aad(blob_id: &str, chunk_index: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(32 + blob_id.len());
    aad.extend_from_slice(b"iroh-vault/v1/blob\0");
    aad.extend_from_slice(blob_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(&chunk_index.to_be_bytes());
    aad
}

fn meta_aad(mode: &str, salt: &[u8; SALT_LEN]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(24 + mode.len() + SALT_LEN);
    aad.extend_from_slice(b"iroh-vault/v1/meta\0");
    aad.extend_from_slice(mode.as_bytes());
    aad.push(0);
    aad.extend_from_slice(salt);
    aad
}

fn split_record_inner(inner: &[u8]) -> Result<(String, Vec<u8>)> {
    if inner.len() < 4 {
        return Err(VaultError::CorruptData(
            "record inner payload truncated".to_string(),
        ));
    }
    let key_len = u32::from_be_bytes([inner[0], inner[1], inner[2], inner[3]]) as usize;
    if inner.len() < 4 + key_len {
        return Err(VaultError::CorruptData(
            "record key length exceeds payload".to_string(),
        ));
    }
    let key = String::from_utf8(inner[4..4 + key_len].to_vec())
        .map_err(|e| VaultError::CorruptData(format!("invalid UTF-8 key: {e}")))?;
    let value = inner[4 + key_len..].to_vec();
    Ok((key, value))
}

fn derive_passphrase_key(
    passphrase: &str,
    salt: &[u8; SALT_LEN],
    iterations: u32,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let iters = NonZeroU32::new(iterations)
        .ok_or_else(|| VaultError::CorruptData("zero PBKDF2 iterations".to_string()))?;
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iters,
        salt,
        passphrase.as_bytes(),
        &mut *out,
    );
    Ok(out)
}

fn derive_auto_key(
    device_key: &Zeroizing<[u8; KEY_LEN]>,
    salt: &[u8; SALT_LEN],
) -> Zeroizing<[u8; KEY_LEN]> {
    let mut ikm = Zeroizing::new([0u8; KEY_LEN + SALT_LEN]);
    ikm[..KEY_LEN].copy_from_slice(&**device_key);
    ikm[KEY_LEN..].copy_from_slice(salt);
    Zeroizing::new(blake3::derive_key("iroh-vault/v1/auto-master-key", &*ikm))
}

fn aead_seal(
    key_bytes: &Zeroizing<[u8; KEY_LEN]>,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; NONCE_LEN], Vec<u8>)> {
    let nonce_bytes = random_bytes::<NONCE_LEN>()?;
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &**key_bytes)
        .map_err(|_| VaultError::Crypto("failed to construct ChaCha20-Poly1305 key".to_string()))?;
    let key = LessSafeKey::new(unbound);
    let mut in_out = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(aad),
        &mut in_out,
    )
    .map_err(|_| VaultError::Crypto("AEAD seal failed".to_string()))?;
    Ok((nonce_bytes, in_out))
}

fn aead_open(
    key_bytes: &Zeroizing<[u8; KEY_LEN]>,
    nonce_bytes: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &**key_bytes)
        .map_err(|_| VaultError::Crypto("failed to construct ChaCha20-Poly1305 key".to_string()))?;
    let key = LessSafeKey::new(unbound);
    let mut in_out = ciphertext.to_vec();
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce_bytes),
            Aad::from(aad),
            &mut in_out,
        )
        .map_err(|_| VaultError::Tampered)?;
    Ok(plain.to_vec())
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| VaultError::Crypto(format!("getrandom failed: {e}")))?;
    Ok(buf)
}

fn decode_fixed<const N: usize>(b64: &str, field: &str) -> Result<[u8; N]> {
    let decoded = BASE64
        .decode(b64)
        .map_err(|e| VaultError::CorruptData(format!("invalid base64 in {field}: {e}")))?;
    decoded.try_into().map_err(|_| {
        VaultError::CorruptData(format!("unexpected length for {field}, expected {N}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let mut rnd = [0u8; 8];
            getrandom::fill(&mut rnd).unwrap();
            let mut hex = String::new();
            for b in rnd {
                use std::fmt::Write as _;
                let _ = write!(&mut hex, "{b:02x}");
            }
            let path = std::env::temp_dir().join(format!("iroh-vault-test-{label}-{hex}"));
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn walk_files(dir: &Path, out: &mut Vec<PathBuf>) {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    walk_files(&p, out);
                } else if p.is_file() {
                    out.push(p);
                }
            }
        }
    }

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Contact {
        id: String,
        alias: String,
        secret_note: String,
    }

    #[test]
    fn passphrase_roundtrip_and_no_plaintext_on_disk() {
        let tmp = TempDir::new("passphrase");
        let secret_phrase = "SUPER_SECRET_TOP_CONFIDENTIAL_PAYLOAD_987654321";
        let secret_key_name = "secret-contact-key-alpha";

        {
            let vault = Vault::open_with_passphrase(tmp.path(), "correct horse battery staple")
                .expect("create vault");
            vault
                .put_bytes("messages", secret_key_name, secret_phrase.as_bytes())
                .expect("put_bytes");
            vault
                .put_json(
                    "contacts",
                    "bob",
                    &Contact {
                        id: "bob-endpoint-id".into(),
                        alias: "Bob".into(),
                        secret_note: secret_phrase.into(),
                    },
                )
                .expect("put_json");
            vault
                .put_blob_chunk("blob-abc", 0, secret_phrase.as_bytes())
                .expect("put_blob_chunk");
            vault
                .put_blob_chunk("blob-abc", 1, b"chunk-two-data")
                .expect("put_blob_chunk 1");
        }

        // Verify plaintext and secret key name do NOT appear anywhere on disk!
        let mut files = Vec::new();
        walk_files(tmp.path(), &mut files);
        assert!(files.len() >= 4, "expected vault files on disk");
        for file in &files {
            let raw = fs::read(file).expect("read raw file");
            assert!(
                !raw.windows(secret_phrase.len())
                    .any(|w| w == secret_phrase.as_bytes()),
                "plaintext leaked in file {}",
                file.display()
            );
            assert!(
                !raw.windows(secret_key_name.len())
                    .any(|w| w == secret_key_name.as_bytes()),
                "key name leaked in file {}",
                file.display()
            );
        }

        // Wrong passphrase must fail immediately with InvalidPassphrase.
        let wrong = Vault::open_with_passphrase(tmp.path(), "wrong passphrase");
        assert!(
            matches!(wrong, Err(VaultError::InvalidPassphrase)),
            "expected InvalidPassphrase, got {wrong:?}"
        );

        // Reopen with correct passphrase and verify all reads.
        let vault = Vault::open_with_passphrase(tmp.path(), "correct horse battery staple")
            .expect("reopen vault");
        assert_eq!(
            vault.get_bytes("messages", secret_key_name).unwrap(),
            Some(secret_phrase.as_bytes().to_vec())
        );
        assert_eq!(
            vault.list_keys("messages").unwrap(),
            vec![secret_key_name.to_string()]
        );
        assert_eq!(
            vault.get_json::<Contact>("contacts", "bob").unwrap(),
            Some(Contact {
                id: "bob-endpoint-id".into(),
                alias: "Bob".into(),
                secret_note: secret_phrase.into(),
            })
        );
        assert_eq!(
            vault.get_blob_chunk("blob-abc", 0).unwrap(),
            Some(secret_phrase.as_bytes().to_vec())
        );
        assert_eq!(
            vault.get_blob_chunk("blob-abc", 1).unwrap(),
            Some(b"chunk-two-data".to_vec())
        );
        assert_eq!(vault.list_blob_chunks("blob-abc").unwrap(), vec![0, 1]);

        // Delete record & blob.
        assert!(vault.delete("messages", secret_key_name).unwrap());
        assert!(!vault.delete("messages", secret_key_name).unwrap());
        assert_eq!(vault.get_bytes("messages", secret_key_name).unwrap(), None);
        assert_eq!(vault.delete_blob("blob-abc").unwrap(), 2);
        assert_eq!(vault.get_blob_chunk("blob-abc", 0).unwrap(), None);
    }

    #[test]
    fn auto_mode_roundtrip_and_tamper_detection() {
        let tmp = TempDir::new("auto");
        {
            let vault = Vault::open_auto(tmp.path()).expect("open_auto create");
            vault.put_bytes("keys", "identity", b"private-ed25519-seed").unwrap();
        }

        // Reopen existing auto vault.
        let vault = Vault::open_auto(tmp.path()).expect("open_auto reopen");
        assert_eq!(
            vault.get_bytes("keys", "identity").unwrap(),
            Some(b"private-ed25519-seed".to_vec())
        );

        // Tamper with ciphertext on disk -> must fail with VaultError::Tampered.
        let file_id = record_file_id("keys", "identity");
        let rec_path = tmp.path().join(NS_DIR).join("keys").join(format!("{file_id}.enc"));
        let mut bytes = fs::read(&rec_path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        fs::write(&rec_path, &bytes).unwrap();

        let tampered = vault.get_bytes("keys", "identity");
        assert!(
            matches!(tampered, Err(VaultError::Tampered)),
            "expected Tampered error, got {tampered:?}"
        );

        // Opening an auto vault with passphrase mode fails with ModeMismatch.
        let mismatch = Vault::open_with_passphrase(tmp.path(), "anything");
        assert!(matches!(mismatch, Err(VaultError::ModeMismatch { .. })));
    }

    #[cfg(unix)]
    #[test]
    fn unix_permissions_and_symlink_rejection() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = TempDir::new("perms");
        let vault = Vault::open_auto(tmp.path()).expect("open_auto");
        vault.put_bytes("state", "k1", b"v1").unwrap();
        vault.put_blob_chunk("b1", 0, b"chunk0").unwrap();

        let root_mode = fs::symlink_metadata(tmp.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(root_mode, 0o700, "vault root dir must be 0700");

        let meta_mode = fs::symlink_metadata(tmp.path().join(VAULT_META_FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(meta_mode, 0o600, "vault.meta must be 0600");

        let dk_mode = fs::symlink_metadata(tmp.path().join(DEVICE_KEY_FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dk_mode, 0o600, "device.key must be 0600");

        let ns_dir = tmp.path().join(NS_DIR).join("state");
        assert_eq!(
            fs::symlink_metadata(&ns_dir).unwrap().permissions().mode() & 0o777,
            0o700,
            "namespace dir must be 0700"
        );

        let rec_path = ns_dir.join(format!("{}.enc", record_file_id("state", "k1")));
        assert_eq!(
            fs::symlink_metadata(&rec_path).unwrap().permissions().mode() & 0o777,
            0o600,
            "record file must be 0600"
        );

        // Symlink attack on vault root must be rejected.
        let link_root = tmp.path().parent().unwrap().join(format!(
            "iroh-vault-symlink-{}",
            record_file_id("a", "b")
        ));
        let _ = fs::remove_file(&link_root);
        symlink(tmp.path(), &link_root).unwrap();
        let res = Vault::open_auto(&link_root);
        let _ = fs::remove_file(&link_root);
        assert!(
            matches!(res, Err(VaultError::SymlinkRejected(_))),
            "expected SymlinkRejected, got {res:?}"
        );

        // Symlink attack on an individual record file must be rejected.
        let evil_key_id = record_file_id("state", "evil");
        let evil_path = ns_dir.join(format!("{evil_key_id}.enc"));
        symlink(&rec_path, &evil_path).unwrap();
        let res = vault.get_bytes("state", "evil");
        assert!(matches!(res, Err(VaultError::SymlinkRejected(_))));
        let res = vault.put_bytes("state", "evil", b"overwrite");
        assert!(matches!(res, Err(VaultError::SymlinkRejected(_))));
    }
}
