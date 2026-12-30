//! Zero-knowledge end-to-end sealed envelopes for blind store-and-forward mailboxes.
//!
//! Envelopes are signed by the sender's Ed25519 [`SecretKey`] and sealed to the recipient's
//! Ed25519 [`EndpointId`] via ephemeral X25519 ECDH (converting the recipient's Edwards public key
//! to a Montgomery point and the recipient's Ed25519 seed to an X25519 scalar per RFC 8032),
//! HKDF-SHA256 key derivation, and `CHACHA20_POLY1305` AEAD.
//!
//! Swarm relay/mailbox nodes only ever see [`SealedEnvelope::recipient_tag`] (a domain-separated
//! BLAKE3 digest of the recipient's public key) and opaque ciphertext.

use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use curve25519_dalek::montgomery::MontgomeryPoint;
use ed25519_dalek::VerifyingKey;
use iroh::{EndpointId, SecretKey, Signature};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize as _, Zeroizing};

use crate::error::{Result, SwarmError};

const RECIPIENT_TAG_DOMAIN: &[u8] = b"omamobile-swarm-recipient-v1";
const SEAL_HKDF_DOMAIN: &[u8] = b"omamobile-swarm-seal-v1";
const SEAL_HKDF_INFO: &[u8] = b"chacha20-poly1305-key";
const SIG_DOMAIN: &[u8] = b"omamobile-swarm-sig-v1\0";
const ENV_AAD_DOMAIN: &[u8] = b"omamobile-swarm-env-v1\0";

/// Application payload carried inside a [`SealedEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvelopePayload {
    pub sender_id: String,
    pub timestamp_ms: u64,
    pub msg_id: String,
    pub kind: String,
    pub body: Vec<u8>,
}

/// Blind, end-to-end encrypted envelope stored and forwarded by swarm nodes.
///
/// Contains no sender identity and no plaintext metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedEnvelope {
    pub id: String,
    pub recipient_tag: String,
    pub ephemeral_pk: [u8; 32],
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub created_at_ms: u64,
    pub ttl_secs: u64,
}

#[derive(Serialize, Deserialize)]
struct SignedInner {
    sender_pubkey: [u8; 32],
    signature: Vec<u8>,
    payload_bytes: Vec<u8>,
}

struct KeyLen32;

impl hkdf::KeyType for KeyLen32 {
    fn len(&self) -> usize {
        32
    }
}

/// Compute the 32-byte hex blind mailbox routing tag for a recipient [`EndpointId`].
pub fn recipient_tag(recipient: &EndpointId) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(RECIPIENT_TAG_DOMAIN);
    hasher.update(recipient.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Sign `payload` with `sender` and seal it to `recipient` so only `recipient` can decrypt it.
pub fn seal_envelope(
    sender: &SecretKey,
    recipient: EndpointId,
    payload: &EnvelopePayload,
    ttl_secs: u64,
) -> Result<SealedEnvelope> {
    let sender_pub = sender.public();

    // Prevent accidental or malicious sender_id spoofing when sender_id parses as an EndpointId.
    if !payload.sender_id.is_empty()
        && let Ok(parsed) = EndpointId::from_str(&payload.sender_id)
        && parsed != sender_pub
    {
        return Err(SwarmError::InvalidInput(
            "payload.sender_id does not match signing SecretKey".to_string(),
        ));
    }

    let id = generate_envelope_id()?;
    let tag = recipient_tag(&recipient);
    let created_at_ms = now_millis();

    // Serialize payload and sign with sender's Ed25519 key, binding recipient & envelope id.
    let payload_bytes = serde_json::to_vec(payload)
        .map_err(|e| SwarmError::Serialization(e.to_string()))?;
    let sig_input = build_signature_input(&recipient, &id, &payload_bytes);
    let sig = sender.sign(&sig_input);

    let inner = SignedInner {
        sender_pubkey: *sender_pub.as_bytes(),
        signature: sig.to_bytes().to_vec(),
        payload_bytes,
    };
    let mut inner_bytes = Zeroizing::new(
        serde_json::to_vec(&inner).map_err(|e| SwarmError::Serialization(e.to_string()))?,
    );

    // Convert recipient Ed25519 public key -> Montgomery X25519 point.
    let recipient_vk = VerifyingKey::from_bytes(recipient.as_bytes())
        .map_err(|e| SwarmError::Crypto(format!("invalid recipient Ed25519 key: {e}")))?;
    let recipient_mont = recipient_vk.to_montgomery();

    // Ephemeral X25519 key exchange.
    let mut ephemeral_sk = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *ephemeral_sk)
        .map_err(|e| SwarmError::Crypto(format!("getrandom failed: {e}")))?;
    let ephemeral_pk = MontgomeryPoint::mul_base_clamped(*ephemeral_sk).to_bytes();
    let shared_point = recipient_mont.mul_clamped(*ephemeral_sk);
    let shared_secret = Zeroizing::new(shared_point.to_bytes());
    if *shared_secret == [0u8; 32] {
        return Err(SwarmError::Crypto(
            "degenerate X25519 shared secret".to_string(),
        ));
    }

    // Derive ChaCha20-Poly1305 key using HKDF-SHA256 bound to (ephemeral_pk || recipient_pk).
    let aead_key = derive_seal_key(&shared_secret, &ephemeral_pk, recipient.as_bytes())?;

    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce)
        .map_err(|e| SwarmError::Crypto(format!("getrandom failed: {e}")))?;

    let aad = build_envelope_aad(&id, &tag, &ephemeral_pk, created_at_ms, ttl_secs);
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &*aead_key)
        .map_err(|_| SwarmError::Crypto("failed to initialize AEAD key".to_string()))?;
    let key = LessSafeKey::new(unbound);

    let mut ciphertext = std::mem::take(&mut *inner_bytes);
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(&aad),
        &mut ciphertext,
    )
    .map_err(|_| SwarmError::Crypto("AEAD seal failed".to_string()))?;

    Ok(SealedEnvelope {
        id,
        recipient_tag: tag,
        ephemeral_pk,
        nonce,
        ciphertext,
        created_at_ms,
        ttl_secs,
    })
}

/// Decrypt `env` using `recipient`'s [`SecretKey`] and verify the sender's Ed25519 signature.
pub fn open_envelope(
    recipient: &SecretKey,
    env: &SealedEnvelope,
) -> Result<(EndpointId, EnvelopePayload)> {
    let recipient_pub = recipient.public();
    let expected_tag = recipient_tag(&recipient_pub);
    if env.recipient_tag != expected_tag {
        return Err(SwarmError::RecipientMismatch);
    }

    // Convert recipient's Ed25519 secret seed to RFC 8032 scalar: SHA-512(seed)[0..32].
    let sk_bytes = Zeroizing::new(recipient.to_bytes());
    let mut sha_out = Sha512::digest(*sk_bytes);
    let mut x25519_scalar = Zeroizing::new([0u8; 32]);
    x25519_scalar.copy_from_slice(&sha_out[..32]);
    sha_out.as_mut_slice().zeroize();

    let shared_point = MontgomeryPoint(env.ephemeral_pk).mul_clamped(*x25519_scalar);
    let shared_secret = Zeroizing::new(shared_point.to_bytes());
    if *shared_secret == [0u8; 32] {
        return Err(SwarmError::Crypto(
            "degenerate X25519 shared secret".to_string(),
        ));
    }

    let aead_key = derive_seal_key(&shared_secret, &env.ephemeral_pk, recipient_pub.as_bytes())?;
    let aad = build_envelope_aad(
        &env.id,
        &env.recipient_tag,
        &env.ephemeral_pk,
        env.created_at_ms,
        env.ttl_secs,
    );

    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &*aead_key)
        .map_err(|_| SwarmError::Crypto("failed to initialize AEAD key".to_string()))?;
    let key = LessSafeKey::new(unbound);

    let mut buf = env.ciphertext.clone();
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(env.nonce),
            Aad::from(&aad),
            &mut buf,
        )
        .map_err(|_| SwarmError::Crypto("AEAD authentication failed".to_string()))?;

    let inner: SignedInner = serde_json::from_slice(plain)
        .map_err(|e| SwarmError::Serialization(format!("invalid inner envelope: {e}")))?;

    let sender_id = EndpointId::from_bytes(&inner.sender_pubkey)
        .map_err(|e| SwarmError::InvalidSignature(format!("invalid sender pubkey: {e}")))?;

    let sig_bytes: [u8; 64] = inner
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| SwarmError::InvalidSignature("invalid Ed25519 signature length".to_string()))?;
    let sig = Signature::from_bytes(&sig_bytes);

    let sig_input = build_signature_input(&recipient_pub, &env.id, &inner.payload_bytes);
    sender_id
        .verify(&sig_input, &sig)
        .map_err(|e| SwarmError::InvalidSignature(format!("signature verification failed: {e}")))?;

    let payload: EnvelopePayload = serde_json::from_slice(&inner.payload_bytes)
        .map_err(|e| SwarmError::Serialization(format!("invalid payload JSON: {e}")))?;

    if !payload.sender_id.is_empty()
        && let Ok(parsed) = EndpointId::from_str(&payload.sender_id)
        && parsed != sender_id
    {
        return Err(SwarmError::InvalidSignature(
            "payload.sender_id disagrees with verified sender key".to_string(),
        ));
    }

    Ok((sender_id, payload))
}

fn derive_seal_key(
    shared_secret: &[u8; 32],
    ephemeral_pk: &[u8; 32],
    recipient_pk: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>> {
    let mut salt_buf = Vec::with_capacity(SEAL_HKDF_DOMAIN.len() + 64);
    salt_buf.extend_from_slice(SEAL_HKDF_DOMAIN);
    salt_buf.extend_from_slice(ephemeral_pk);
    salt_buf.extend_from_slice(recipient_pk);

    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &salt_buf);
    let prk = salt.extract(shared_secret);
    let info = [SEAL_HKDF_INFO];
    let okm = prk
        .expand(&info, KeyLen32)
        .map_err(|_| SwarmError::Crypto("HKDF expand failed".to_string()))?;
    let mut key = Zeroizing::new([0u8; 32]);
    okm.fill(&mut *key)
        .map_err(|_| SwarmError::Crypto("HKDF fill failed".to_string()))?;
    Ok(key)
}

fn build_signature_input(
    recipient: &EndpointId,
    envelope_id: &str,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(SIG_DOMAIN.len() + 32 + envelope_id.len() + 1 + payload_bytes.len());
    out.extend_from_slice(SIG_DOMAIN);
    out.extend_from_slice(recipient.as_bytes());
    out.extend_from_slice(envelope_id.as_bytes());
    out.push(0);
    out.extend_from_slice(payload_bytes);
    out
}

fn build_envelope_aad(
    id: &str,
    recipient_tag: &str,
    ephemeral_pk: &[u8; 32],
    created_at_ms: u64,
    ttl_secs: u64,
) -> Vec<u8> {
    let mut aad =
        Vec::with_capacity(ENV_AAD_DOMAIN.len() + id.len() + recipient_tag.len() + 2 + 32 + 16);
    aad.extend_from_slice(ENV_AAD_DOMAIN);
    aad.extend_from_slice(id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(recipient_tag.as_bytes());
    aad.push(0);
    aad.extend_from_slice(ephemeral_pk);
    aad.extend_from_slice(&created_at_ms.to_be_bytes());
    aad.extend_from_slice(&ttl_secs.to_be_bytes());
    aad
}

fn generate_envelope_id() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|e| SwarmError::Crypto(format!("getrandom failed: {e}")))?;
    let mut hex = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

pub(crate) fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_envelope_roundtrip_wrong_recipient_tamper_and_zero_knowledge() {
        let alice = SecretKey::generate();
        let bob = SecretKey::generate();
        let eve = SecretKey::generate();

        let secret_text = "ULTRA_SECRET_MESSAGE_BODY_42_DO_NOT_LEAK";
        let payload = EnvelopePayload {
            sender_id: alice.public().to_string(),
            timestamp_ms: 1_700_000_000_123,
            msg_id: "msg-secret-001".to_string(),
            kind: "chat/text".to_string(),
            body: secret_text.as_bytes().to_vec(),
        };

        let env = seal_envelope(&alice, bob.public(), &payload, 3600).expect("seal envelope");

        // Zero-knowledge check: serialized SealedEnvelope must contain NO plaintext, msg_id,
        // kind, or Alice's EndpointId.
        let wire = serde_json::to_vec(&env).expect("serialize envelope");
        for forbidden in [
            secret_text.as_bytes(),
            b"msg-secret-001",
            b"chat/text",
            alice.public().to_string().as_bytes(),
        ] {
            assert!(
                !wire.windows(forbidden.len()).any(|w| w == forbidden),
                "sealed envelope leaked forbidden plaintext!"
            );
        }

        // Bob opens and verifies Alice's signature + payload.
        let (verified_sender, opened) = open_envelope(&bob, &env).expect("bob open envelope");
        assert_eq!(verified_sender, alice.public());
        assert_eq!(opened, payload);

        // Wrong recipient (Eve) fails immediately with RecipientMismatch.
        let wrong_recipient = open_envelope(&eve, &env);
        assert!(matches!(wrong_recipient, Err(SwarmError::RecipientMismatch)));

        // Even if Eve rewrites recipient_tag to her own tag, AAD + ECDH decryption fails.
        let mut forged_tag = env.clone();
        forged_tag.recipient_tag = recipient_tag(&eve.public());
        assert!(open_envelope(&eve, &forged_tag).is_err());

        // Tampering with ciphertext fails AEAD authentication.
        let mut tampered_ct = env.clone();
        let last = tampered_ct.ciphertext.len() - 1;
        tampered_ct.ciphertext[last] ^= 0x80;
        assert!(open_envelope(&bob, &tampered_ct).is_err());

        // Tampering with metadata (ttl_secs) fails AAD check.
        let mut tampered_meta = env.clone();
        tampered_meta.ttl_secs = 999_999;
        assert!(open_envelope(&bob, &tampered_meta).is_err());
    }
}
