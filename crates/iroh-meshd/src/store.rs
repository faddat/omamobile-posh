//! Encrypted persistent store backed 100% by [`iroh_vault::Vault`].
//!
//! Zero plaintext keys, contacts, messages, outbox items, transfers, chunks, or drop tickets ever
//! touch disk outside the ChaCha20-Poly1305 authenticated vault.

use std::sync::Arc;

use iroh::SecretKey;
use iroh_transport::PrivacyPolicy;
use iroh_vault::Vault;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{MeshError, Result};
use crate::types::{ContactRecord, DropTicket, MessageRecord, MessageStatus, TransferRecord};

const NS_IDENTITY: &str = "identity";
const NS_CONTACTS: &str = "contacts";
const NS_MESSAGES: &str = "messages";
const NS_OUTBOX: &str = "outbox";
const NS_TRANSFERS: &str = "transfers";
const NS_DROPS: &str = "drops";

const KEY_SECRET_KEY: &str = "secret_key";
const KEY_SETTINGS: &str = "settings";

/// Encrypted persisted node settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeSettings {
    pub display_name: String,
    pub privacy_policy: PrivacyPolicy,
    #[serde(default)]
    pub swarm_nodes: Vec<String>,
}

/// Encrypted persisted pending outbound message for direct retry / blind-swarm tracking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxItem {
    pub msg_id: String,
    pub peer_id: String,
    pub text: String,
    pub timestamp_ms: u64,
    pub attempts: u32,
    pub swarm_deposited: bool,
    #[serde(default)]
    pub last_error: Option<String>,
}

/// High-level encrypted store wrapping [`Vault`].
#[derive(Clone)]
pub struct MeshStore {
    vault: Arc<Vault>,
}

impl MeshStore {
    /// Wrap an opened [`Vault`].
    pub fn new(vault: Arc<Vault>) -> Self {
        Self { vault }
    }

    /// Access the underlying encrypted [`Vault`] directly (e.g. for blob chunk inspection).
    pub fn vault(&self) -> &Arc<Vault> {
        &self.vault
    }

    /// Load the persisted Ed25519 [`SecretKey`], or generate and persist a fresh one if absent.
    pub fn load_or_create_secret_key(&self) -> Result<SecretKey> {
        if let Some(raw) = self.vault.get_bytes(NS_IDENTITY, KEY_SECRET_KEY)? {
            let bytes = Zeroizing::new(raw);
            let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                MeshError::InvalidInput(format!(
                    "corrupt secret_key length {} (expected 32)",
                    bytes.len()
                ))
            })?;
            return Ok(SecretKey::from_bytes(&arr));
        }

        let sk = SecretKey::generate();
        let bytes = Zeroizing::new(sk.to_bytes());
        self.vault.put_bytes(NS_IDENTITY, KEY_SECRET_KEY, &*bytes)?;
        Ok(sk)
    }

    /// Load persisted [`NodeSettings`], or initialize and save `default_settings`.
    pub fn load_or_init_settings(&self, default_settings: NodeSettings) -> Result<NodeSettings> {
        if let Some(existing) = self.vault.get_json::<NodeSettings>(NS_IDENTITY, KEY_SETTINGS)? {
            return Ok(existing);
        }
        self.vault
            .put_json(NS_IDENTITY, KEY_SETTINGS, &default_settings)?;
        Ok(default_settings)
    }

    /// Persist updated [`NodeSettings`].
    pub fn save_settings(&self, settings: &NodeSettings) -> Result<()> {
        self.vault.put_json(NS_IDENTITY, KEY_SETTINGS, settings)?;
        Ok(())
    }

    // ---- Contacts ----

    pub fn save_contact(&self, contact: &ContactRecord) -> Result<()> {
        self.vault
            .put_json(NS_CONTACTS, &contact.endpoint_id, contact)?;
        Ok(())
    }

    pub fn get_contact(&self, endpoint_id: &str) -> Result<Option<ContactRecord>> {
        Ok(self.vault.get_json(NS_CONTACTS, endpoint_id)?)
    }

    pub fn delete_contact(&self, endpoint_id: &str) -> Result<bool> {
        Ok(self.vault.delete(NS_CONTACTS, endpoint_id)?)
    }

    pub fn list_contacts(&self) -> Result<Vec<ContactRecord>> {
        let mut contacts = Vec::new();
        for key in self.vault.list_keys(NS_CONTACTS)? {
            if let Some(c) = self.vault.get_json::<ContactRecord>(NS_CONTACTS, &key)? {
                contacts.push(c);
            }
        }
        contacts.sort_by(|a, b| {
            b.last_seen_ms
                .cmp(&a.last_seen_ms)
                .then_with(|| a.nickname.cmp(&b.nickname))
        });
        Ok(contacts)
    }

    // ---- Messages ----

    fn message_key(peer_id: &str, msg_id: &str) -> String {
        format!("{peer_id}/{msg_id}")
    }

    pub fn save_message(&self, msg: &MessageRecord) -> Result<()> {
        let key = Self::message_key(&msg.peer_id, &msg.id);
        self.vault.put_json(NS_MESSAGES, &key, msg)?;
        Ok(())
    }

    pub fn get_message(&self, peer_id: &str, msg_id: &str) -> Result<Option<MessageRecord>> {
        let key = Self::message_key(peer_id, msg_id);
        Ok(self.vault.get_json(NS_MESSAGES, &key)?)
    }

    pub fn update_message_status(
        &self,
        peer_id: &str,
        msg_id: &str,
        status: MessageStatus,
    ) -> Result<Option<MessageRecord>> {
        let Some(mut msg) = self.get_message(peer_id, msg_id)? else {
            return Ok(None);
        };
        msg.status = status;
        self.save_message(&msg)?;
        Ok(Some(msg))
    }

    pub fn list_messages(&self, peer_id: &str, limit: Option<usize>) -> Result<Vec<MessageRecord>> {
        let prefix = format!("{peer_id}/");
        let mut msgs = Vec::new();
        for key in self.vault.list_keys(NS_MESSAGES)? {
            if !key.starts_with(&prefix) {
                continue;
            }
            if let Some(m) = self.vault.get_json::<MessageRecord>(NS_MESSAGES, &key)? {
                msgs.push(m);
            }
        }
        msgs.sort_by(|a, b| a.timestamp_ms.cmp(&b.timestamp_ms).then_with(|| a.id.cmp(&b.id)));
        if let Some(lim) = limit
            && msgs.len() > lim
        {
            let drain_count = msgs.len() - lim;
            msgs.drain(..drain_count);
        }
        Ok(msgs)
    }

    // ---- Outbox ----

    pub fn save_outbox_item(&self, item: &OutboxItem) -> Result<()> {
        self.vault.put_json(NS_OUTBOX, &item.msg_id, item)?;
        Ok(())
    }

    pub fn delete_outbox_item(&self, msg_id: &str) -> Result<bool> {
        Ok(self.vault.delete(NS_OUTBOX, msg_id)?)
    }

    pub fn list_outbox(&self) -> Result<Vec<OutboxItem>> {
        let mut items = Vec::new();
        for key in self.vault.list_keys(NS_OUTBOX)? {
            if let Some(item) = self.vault.get_json::<OutboxItem>(NS_OUTBOX, &key)? {
                items.push(item);
            }
        }
        items.sort_by(|a, b| a.timestamp_ms.cmp(&b.timestamp_ms));
        Ok(items)
    }

    // ---- Transfers & Encrypted Chunks ----

    pub fn save_transfer(&self, transfer: &TransferRecord) -> Result<()> {
        self.vault
            .put_json(NS_TRANSFERS, &transfer.transfer_id, transfer)?;
        Ok(())
    }

    pub fn get_transfer(&self, transfer_id: &str) -> Result<Option<TransferRecord>> {
        Ok(self.vault.get_json(NS_TRANSFERS, transfer_id)?)
    }

    pub fn list_transfers(&self) -> Result<Vec<TransferRecord>> {
        let mut transfers = Vec::new();
        for key in self.vault.list_keys(NS_TRANSFERS)? {
            if let Some(t) = self.vault.get_json::<TransferRecord>(NS_TRANSFERS, &key)? {
                transfers.push(t);
            }
        }
        transfers.sort_by(|a, b| b.updated_at_ms.cmp(&a.updated_at_ms));
        Ok(transfers)
    }

    /// Persist one verified chunk encrypted inside the vault.
    pub fn put_transfer_chunk(
        &self,
        transfer_id: &str,
        chunk_index: u32,
        bytes: &[u8],
    ) -> Result<()> {
        self.vault
            .put_blob_chunk(transfer_id, u64::from(chunk_index), bytes)?;
        Ok(())
    }

    /// Load one decrypted transfer chunk from the vault.
    pub fn get_transfer_chunk(
        &self,
        transfer_id: &str,
        chunk_index: u32,
    ) -> Result<Option<Vec<u8>>> {
        Ok(self
            .vault
            .get_blob_chunk(transfer_id, u64::from(chunk_index))?)
    }

    /// Return the contiguous prefix count of chunks `0..next_chunk` already stored in the vault.
    pub fn contiguous_chunk_prefix(&self, transfer_id: &str, total_chunks: u32) -> Result<u32> {
        let present = self.vault.list_blob_chunks(transfer_id)?;
        let mut next = 0u32;
        for idx in present {
            if next >= total_chunks {
                break;
            }
            if idx == u64::from(next) {
                next += 1;
            } else if idx > u64::from(next) {
                break;
            }
        }
        Ok(next)
    }

    /// Remove all staged encrypted chunks for `transfer_id`.
    pub fn delete_transfer_chunks(&self, transfer_id: &str) -> Result<usize> {
        Ok(self.vault.delete_blob(transfer_id)?)
    }

    // ---- File Drop Tickets ----

    pub fn save_drop_ticket(&self, ticket: &DropTicket) -> Result<()> {
        self.vault.put_json(NS_DROPS, &ticket.ticket_id, ticket)?;
        Ok(())
    }

    pub fn delete_drop_ticket(&self, ticket_id: &str) -> Result<bool> {
        Ok(self.vault.delete(NS_DROPS, ticket_id)?)
    }

    pub fn list_drop_tickets(&self) -> Result<Vec<DropTicket>> {
        let mut drops = Vec::new();
        for key in self.vault.list_keys(NS_DROPS)? {
            if let Some(d) = self.vault.get_json::<DropTicket>(NS_DROPS, &key)? {
                drops.push(d);
            }
        }
        drops.sort_by(|a, b| b.created_at_ms.cmp(&a.created_at_ms));
        Ok(drops)
    }

    /// Look up a persisted drop ticket matching `token` and `blake3_root` using constant-time
    /// comparison on the secret token.
    pub fn find_drop_ticket_by_token(
        &self,
        token: &str,
        blake3_root: &str,
    ) -> Result<Option<DropTicket>> {
        let token_bytes = token.as_bytes();
        for ticket in self.list_drop_tickets()? {
            if constant_time_eq(ticket.token.as_bytes(), token_bytes)
                && ticket.blake3_root == blake3_root
            {
                return Ok(Some(ticket));
            }
        }
        Ok(None)
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{MessageDirection, MessageKind, random_hex};
    use std::path::PathBuf;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(label: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "iroh-meshd-store-{label}-{}",
                random_hex(6).unwrap()
            ));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn encrypted_store_roundtrip_resume_prefix_and_drop_lookup() {
        let tmp = TempDir::new("rt");
        let vault = Arc::new(Vault::open_auto(&tmp.0).unwrap());
        let store = MeshStore::new(vault);

        let sk1 = store.load_or_create_secret_key().unwrap();
        let sk2 = store.load_or_create_secret_key().unwrap();
        assert_eq!(sk1.public(), sk2.public());

        let msg = MessageRecord {
            id: "m1".into(),
            peer_id: "peer-a".into(),
            direction: MessageDirection::Outgoing,
            kind: MessageKind::Text,
            text: "secret-hello".into(),
            file: None,
            status: MessageStatus::Queued,
            transport_used: None,
            timestamp_ms: 100,
        };
        store.save_message(&msg).unwrap();
        let updated = store
            .update_message_status("peer-a", "m1", MessageStatus::Delivered)
            .unwrap()
            .unwrap();
        assert_eq!(updated.status, MessageStatus::Delivered);
        assert_eq!(store.list_messages("peer-a", None).unwrap().len(), 1);

        // Resume prefix skips gaps cleanly: chunks 0, 1, 3 -> contiguous prefix = 2.
        store.put_transfer_chunk("tx-1", 0, b"aaa").unwrap();
        store.put_transfer_chunk("tx-1", 1, b"bbb").unwrap();
        store.put_transfer_chunk("tx-1", 3, b"ddd").unwrap();
        assert_eq!(store.contiguous_chunk_prefix("tx-1", 5).unwrap(), 2);
        assert_eq!(store.delete_transfer_chunks("tx-1").unwrap(), 3);

        let drop = DropTicket {
            ticket_id: "tk1".into(),
            token: "secret-token-xyz".into(),
            file_name: "test.bin".into(),
            size_bytes: 12,
            blake3_root: "a".repeat(64),
            chunk_size: 262_144,
            total_chunks: 1,
            endpoint_id: sk1.public().to_string(),
            direct_addrs: vec![],
            relay_url: None,
            uri: "omesh://file/test".into(),
            local_path: "/tmp/test.bin".into(),
            created_at_ms: 1,
        };
        store.save_drop_ticket(&drop).unwrap();
        assert!(
            store
                .find_drop_ticket_by_token("secret-token-xyz", &"a".repeat(64))
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .find_drop_ticket_by_token("wrong-token", &"a".repeat(64))
                .unwrap()
                .is_none()
        );
    }
}
