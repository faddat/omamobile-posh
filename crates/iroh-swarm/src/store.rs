//! Encrypted-at-rest blind mailbox store backed by [`iroh_vault::Vault`].

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use iroh_vault::Vault;
use serde::{Deserialize, Serialize};

use crate::error::{Result, SwarmError};
use crate::sealed::{SealedEnvelope, now_millis};

const MAILBOX_NAMESPACE: &str = "swarm_mailbox";

/// Capacity and TTL limits for [`SwarmStore`].
#[derive(Debug, Clone)]
pub struct StoreConfig {
    /// Maximum number of live envelopes stored per `recipient_tag`.
    pub max_per_recipient: usize,
    /// Maximum total approximate bytes stored across all mailboxes.
    pub max_total_bytes: usize,
    /// Maximum allowed serialized size of a single envelope.
    pub max_envelope_bytes: usize,
    /// Default TTL when an envelope specifies `ttl_secs == 0`.
    pub default_ttl_secs: u64,
    /// Upper bound on envelope TTL.
    pub max_ttl_secs: u64,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            max_per_recipient: 256,
            max_total_bytes: 64 * 1024 * 1024,
            max_envelope_bytes: 2 * 1024 * 1024,
            default_ttl_secs: 7 * 24 * 3600,
            max_ttl_secs: 30 * 24 * 3600,
        }
    }
}

/// A page of envelopes returned by [`SwarmStore::fetch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchPage {
    pub envelopes: Vec<SealedEnvelope>,
    pub next_cursor: Option<String>,
    pub has_more: bool,
}

/// Summary metrics for a swarm mailbox node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmStats {
    pub stored_envelopes: usize,
    pub stored_bytes: usize,
    pub uptime_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredRecord {
    envelope: SealedEnvelope,
    stored_at_ms: u64,
    expires_at_ms: u64,
    approx_bytes: usize,
}

#[derive(Debug, Clone)]
struct IndexEntry {
    id: String,
    stored_at_ms: u64,
    expires_at_ms: u64,
    approx_bytes: usize,
}

#[derive(Default)]
struct StoreIndex {
    /// `recipient_tag -> entries` sorted by `(stored_at_ms, id)`.
    by_recipient: HashMap<String, Vec<IndexEntry>>,
    total_envelopes: usize,
    total_bytes: usize,
}

/// Vault-backed encrypted store-and-forward mailbox.
pub struct SwarmStore {
    vault: Arc<Vault>,
    config: StoreConfig,
    started_at: Instant,
    index: RwLock<StoreIndex>,
}

impl SwarmStore {
    /// Open a [`SwarmStore`] backed by `vault`, rebuilding the in-memory index and pruning
    /// expired envelopes on startup.
    pub fn open(vault: Arc<Vault>, config: StoreConfig) -> Result<Self> {
        let now = now_millis();
        let mut idx = StoreIndex::default();

        for key in vault.list_keys(MAILBOX_NAMESPACE)? {
            let Some(rec) = vault.get_json::<StoredRecord>(MAILBOX_NAMESPACE, &key)? else {
                continue;
            };
            if rec.expires_at_ms <= now {
                let _ = vault.delete(MAILBOX_NAMESPACE, &key);
                continue;
            }
            let tag = rec.envelope.recipient_tag.clone();
            idx.total_envelopes += 1;
            idx.total_bytes = idx.total_bytes.saturating_add(rec.approx_bytes);
            idx.by_recipient.entry(tag).or_default().push(IndexEntry {
                id: rec.envelope.id,
                stored_at_ms: rec.stored_at_ms,
                expires_at_ms: rec.expires_at_ms,
                approx_bytes: rec.approx_bytes,
            });
        }

        for entries in idx.by_recipient.values_mut() {
            entries.sort_by(|a, b| (a.stored_at_ms, &a.id).cmp(&(b.stored_at_ms, &b.id)));
        }

        Ok(Self {
            vault,
            config,
            started_at: Instant::now(),
            index: RwLock::new(idx),
        })
    }

    /// Idempotently store a [`SealedEnvelope`], enforcing size, quota, and TTL rules.
    /// Returns the stored envelope's `id`.
    pub fn deposit(&self, envelope: SealedEnvelope) -> Result<String> {
        validate_envelope(&envelope)?;
        let approx_bytes = serde_json::to_vec(&envelope)
            .map_err(|e| SwarmError::Serialization(e.to_string()))?
            .len();
        if approx_bytes > self.config.max_envelope_bytes {
            return Err(SwarmError::QuotaExceeded(format!(
                "envelope size {approx_bytes} exceeds max {}",
                self.config.max_envelope_bytes
            )));
        }

        let mut idx = self
            .index
            .write()
            .map_err(|_| SwarmError::Transport("store lock poisoned".to_string()))?;
        let now = now_millis();
        self.prune_locked(&mut idx, now)?;

        // Idempotent deposit by (recipient_tag, id).
        if let Some(entries) = idx.by_recipient.get(&envelope.recipient_tag)
            && entries.iter().any(|e| e.id == envelope.id)
        {
            return Ok(envelope.id);
        }

        let recipient_count = idx
            .by_recipient
            .get(&envelope.recipient_tag)
            .map_or(0, Vec::len);
        if recipient_count >= self.config.max_per_recipient {
            return Err(SwarmError::QuotaExceeded(format!(
                "recipient mailbox reached limit {}",
                self.config.max_per_recipient
            )));
        }
        if idx.total_bytes.saturating_add(approx_bytes) > self.config.max_total_bytes {
            return Err(SwarmError::QuotaExceeded(format!(
                "store byte limit {} exceeded",
                self.config.max_total_bytes
            )));
        }

        let ttl_secs = if envelope.ttl_secs == 0 {
            self.config.default_ttl_secs
        } else {
            envelope.ttl_secs.min(self.config.max_ttl_secs)
        };
        let expires_at_ms = now.saturating_add(ttl_secs.saturating_mul(1000));
        let id = envelope.id.clone();
        let tag = envelope.recipient_tag.clone();

        let rec = StoredRecord {
            envelope,
            stored_at_ms: now,
            expires_at_ms,
            approx_bytes,
        };
        let vault_key = make_vault_key(&tag, &id);
        self.vault.put_json(MAILBOX_NAMESPACE, &vault_key, &rec)?;

        let entries = idx.by_recipient.entry(tag).or_default();
        entries.push(IndexEntry {
            id: id.clone(),
            stored_at_ms: now,
            expires_at_ms,
            approx_bytes,
        });
        entries.sort_by(|a, b| (a.stored_at_ms, &a.id).cmp(&(b.stored_at_ms, &b.id)));
        idx.total_envelopes += 1;
        idx.total_bytes = idx.total_bytes.saturating_add(approx_bytes);

        Ok(id)
    }

    /// Fetch up to `limit` live envelopes for `recipient_tag`, optionally resuming after `cursor`.
    pub fn fetch(
        &self,
        recipient_tag: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<FetchPage> {
        validate_tag(recipient_tag)?;
        let limit = limit.clamp(1, 256);

        let mut idx = self
            .index
            .write()
            .map_err(|_| SwarmError::Transport("store lock poisoned".to_string()))?;
        let now = now_millis();
        self.prune_locked(&mut idx, now)?;

        let Some(entries) = idx.by_recipient.get(recipient_tag) else {
            return Ok(FetchPage {
                envelopes: Vec::new(),
                next_cursor: None,
                has_more: false,
            });
        };

        let start = if let Some(cur) = cursor {
            entries
                .iter()
                .position(|e| e.id == cur)
                .map_or(0, |pos| pos + 1)
        } else {
            0
        };

        let slice = if start < entries.len() {
            &entries[start..]
        } else {
            &[]
        };

        let take_count = slice.len().min(limit);
        let has_more = slice.len() > take_count;

        let mut envelopes = Vec::with_capacity(take_count);
        for entry in &slice[..take_count] {
            let vault_key = make_vault_key(recipient_tag, &entry.id);
            if let Some(rec) = self.vault.get_json::<StoredRecord>(MAILBOX_NAMESPACE, &vault_key)? {
                envelopes.push(rec.envelope);
            }
        }

        let next_cursor = if has_more {
            envelopes.last().map(|e| e.id.clone())
        } else {
            None
        };

        Ok(FetchPage {
            envelopes,
            next_cursor,
            has_more,
        })
    }

    /// Delete acknowledged envelope IDs belonging strictly to `recipient_tag`.
    /// Returns the number of envelopes actually deleted.
    pub fn ack_delete(&self, recipient_tag: &str, ids: &[String]) -> Result<usize> {
        validate_tag(recipient_tag)?;
        if ids.is_empty() {
            return Ok(0);
        }

        let id_set: HashSet<&str> = ids.iter().map(String::as_str).collect();
        let mut idx = self
            .index
            .write()
            .map_err(|_| SwarmError::Transport("store lock poisoned".to_string()))?;

        let mut deleted = 0usize;
        let mut bytes_freed = 0usize;
        let mut should_remove_bucket = false;

        if let Some(entries) = idx.by_recipient.get_mut(recipient_tag) {
            let mut remaining = Vec::with_capacity(entries.len());
            for entry in entries.drain(..) {
                if id_set.contains(entry.id.as_str()) {
                    let vault_key = make_vault_key(recipient_tag, &entry.id);
                    let _ = self.vault.delete(MAILBOX_NAMESPACE, &vault_key)?;
                    deleted += 1;
                    bytes_freed = bytes_freed.saturating_add(entry.approx_bytes);
                } else {
                    remaining.push(entry);
                }
            }
            *entries = remaining;
            should_remove_bucket = entries.is_empty();
        }

        if should_remove_bucket {
            idx.by_recipient.remove(recipient_tag);
        }
        idx.total_envelopes = idx.total_envelopes.saturating_sub(deleted);
        idx.total_bytes = idx.total_bytes.saturating_sub(bytes_freed);

        Ok(deleted)
    }

    /// Prune all expired envelopes from disk and memory. Returns the number pruned.
    pub fn prune_expired(&self) -> Result<usize> {
        let mut idx = self
            .index
            .write()
            .map_err(|_| SwarmError::Transport("store lock poisoned".to_string()))?;
        self.prune_locked(&mut idx, now_millis())
    }

    /// Return current mailbox statistics.
    pub fn stats(&self) -> SwarmStats {
        let (stored_envelopes, stored_bytes) = self
            .index
            .read()
            .map(|idx| (idx.total_envelopes, idx.total_bytes))
            .unwrap_or((0, 0));
        SwarmStats {
            stored_envelopes,
            stored_bytes,
            uptime_secs: self.started_at.elapsed().as_secs(),
        }
    }

    fn prune_locked(&self, idx: &mut StoreIndex, now_ms: u64) -> Result<usize> {
        let mut removed = 0usize;
        let mut bytes_freed = 0usize;
        let mut empty_tags = Vec::new();

        for (tag, entries) in &mut idx.by_recipient {
            let mut kept = Vec::with_capacity(entries.len());
            for entry in entries.drain(..) {
                if entry.expires_at_ms <= now_ms {
                    let vault_key = make_vault_key(tag, &entry.id);
                    let _ = self.vault.delete(MAILBOX_NAMESPACE, &vault_key)?;
                    removed += 1;
                    bytes_freed = bytes_freed.saturating_add(entry.approx_bytes);
                } else {
                    kept.push(entry);
                }
            }
            *entries = kept;
            if entries.is_empty() {
                empty_tags.push(tag.clone());
            }
        }

        for tag in empty_tags {
            idx.by_recipient.remove(&tag);
        }
        idx.total_envelopes = idx.total_envelopes.saturating_sub(removed);
        idx.total_bytes = idx.total_bytes.saturating_sub(bytes_freed);
        Ok(removed)
    }
}

fn make_vault_key(recipient_tag: &str, envelope_id: &str) -> String {
    format!("{recipient_tag}/{envelope_id}")
}

fn validate_tag(tag: &str) -> Result<()> {
    if tag.len() != 64 || !tag.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SwarmError::InvalidInput(
            "recipient_tag must be a 64-char hex string".to_string(),
        ));
    }
    Ok(())
}

fn validate_envelope(env: &SealedEnvelope) -> Result<()> {
    if env.id.is_empty()
        || env.id.len() > 128
        || !env
            .id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(SwarmError::InvalidInput(
            "invalid envelope id".to_string(),
        ));
    }
    validate_tag(&env.recipient_tag)?;
    if env.ciphertext.is_empty() {
        return Err(SwarmError::InvalidInput(
            "envelope ciphertext must not be empty".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    use iroh::SecretKey;

    use crate::sealed::{EnvelopePayload, recipient_tag, seal_envelope};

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
            Self(std::env::temp_dir().join(format!("iroh-swarm-store-{label}-{hex}")))
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn store_pagination_quota_persistence_and_encrypted_at_rest() {
        let tmp = TempDir::new("quota");
        let alice = SecretKey::generate();
        let bob = SecretKey::generate();
        let bob_tag = recipient_tag(&bob.public());

        let cfg = StoreConfig {
            max_per_recipient: 3,
            max_total_bytes: 1024 * 1024,
            max_envelope_bytes: 64 * 1024,
            default_ttl_secs: 600,
            max_ttl_secs: 3600,
        };

        let mut ids = Vec::new();
        {
            let vault = Arc::new(Vault::open_auto(&tmp.0).unwrap());
            let store = SwarmStore::open(vault, cfg.clone()).unwrap();

            for i in 0..3 {
                let payload = EnvelopePayload {
                    sender_id: alice.public().to_string(),
                    timestamp_ms: 1000 + i,
                    msg_id: format!("m-{i}"),
                    kind: "chat/text".into(),
                    body: format!("message {i}").into_bytes(),
                };
                let env = seal_envelope(&alice, bob.public(), &payload, 600).unwrap();
                let id = store.deposit(env).unwrap();
                ids.push(id);
            }

            // 4th envelope exceeds max_per_recipient = 3.
            let payload4 = EnvelopePayload {
                sender_id: alice.public().to_string(),
                timestamp_ms: 2000,
                msg_id: "m-4".into(),
                kind: "chat/text".into(),
                body: b"overflow".to_vec(),
            };
            let env4 = seal_envelope(&alice, bob.public(), &payload4, 600).unwrap();
            assert!(matches!(
                store.deposit(env4),
                Err(SwarmError::QuotaExceeded(_))
            ));
        }

        // Reopen store from same vault -> index rebuilt cleanly & paginated fetch works.
        let vault = Arc::new(Vault::open_auto(&tmp.0).unwrap());
        let store = SwarmStore::open(vault, cfg).unwrap();
        assert_eq!(store.stats().stored_envelopes, 3);

        let page1 = store.fetch(&bob_tag, None, 2).unwrap();
        assert_eq!(page1.envelopes.len(), 2);
        assert!(page1.has_more);
        assert!(page1.next_cursor.is_some());

        let page2 = store.fetch(&bob_tag, page1.next_cursor.as_deref(), 2).unwrap();
        assert_eq!(page2.envelopes.len(), 1);
        assert!(!page2.has_more);
        assert!(page2.next_cursor.is_none());

        // Ack-delete first 2 envelopes.
        let del = store.ack_delete(&bob_tag, &ids[..2]).unwrap();
        assert_eq!(del, 2);
        assert_eq!(store.stats().stored_envelopes, 1);
    }
}
