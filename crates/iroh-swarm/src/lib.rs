//! Pure-Iroh zero-knowledge blind store-and-forward mailbox protocol.
//!
//! Peers can deposit end-to-end encrypted, sender-signed [`SealedEnvelope`]s onto any swarm node
//! running [`SwarmServer`] over [`SWARM_ALPN`]. The swarm node encrypts stored envelopes at rest
//! inside [`iroh_vault::Vault`] and enforces strict TLS-authenticated `EndpointId` ownership on
//! `Fetch` and `AckDelete`.

mod error;
pub mod protocol;
pub mod sealed;
pub mod store;

pub use error::{Result, SwarmError};
pub use protocol::{SWARM_ALPN, SwarmClient, SwarmRequest, SwarmResponse, SwarmServer};
pub use sealed::{EnvelopePayload, SealedEnvelope, open_envelope, recipient_tag, seal_envelope};
pub use store::{FetchPage, StoreConfig, SwarmStats, SwarmStore};

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs;
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    use iroh::dns::DnsResolver;
    use iroh::endpoint::{NetReportConfig, PortmapperConfig, presets};
    use iroh::{Endpoint, EndpointAddr, RelayMode, SecretKey};
    use iroh_vault::Vault;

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
            Self(std::env::temp_dir().join(format!("iroh-swarm-test-{label}-{hex}")))
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    async fn loopback_endpoint(sk: SecretKey, alpns: Vec<Vec<u8>>) -> Endpoint {
        Endpoint::builder(presets::Minimal)
            .secret_key(sk)
            .alpns(alpns)
            .clear_ip_transports()
            .clear_address_lookup()
            .portmapper_config(PortmapperConfig::Disabled)
            .bind_addr(SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("bind_addr")
            .relay_mode(RelayMode::Disabled)
            .dns_resolver(DnsResolver::builder().disable_fallback().build())
            .net_report_config(NetReportConfig::minimal())
            .bind()
            .await
            .expect("bind loopback endpoint")
    }

    fn loopback_addr(ep: &Endpoint) -> EndpointAddr {
        let sock = ep.bound_sockets()[0];
        EndpointAddr::new(ep.id()).with_ip_addr(sock)
    }

    #[tokio::test]
    async fn live_three_peer_blind_store_and_forward_mailbox() {
        let tmp = TempDir::new("live3");
        let vault = Arc::new(Vault::open_auto(&tmp.0).expect("open swarm vault"));
        let store = Arc::new(SwarmStore::open(vault, StoreConfig::default()).expect("open store"));
        let server = SwarmServer::new(store.clone());

        let swarm_sk = SecretKey::generate();
        let alice_sk = SecretKey::generate();
        let bob_sk = SecretKey::generate();
        let eve_sk = SecretKey::generate();

        let swarm_ep = loopback_endpoint(swarm_sk, vec![SWARM_ALPN.to_vec()]).await;
        let swarm_addr = loopback_addr(&swarm_ep);

        // Spawn swarm accept loop.
        let server_ep = swarm_ep.clone();
        let server_clone = server.clone();
        let accept_task = tokio::spawn(async move {
            while let Some(incoming) = server_ep.accept().await {
                let srv = server_clone.clone();
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
                        let _ = srv.handle_connection(conn).await;
                    }
                });
            }
        });

        // 1. Alice seals & deposits an envelope to swarm_node while Bob is offline.
        let alice_ep = loopback_endpoint(alice_sk.clone(), vec![]).await;
        let secret_body = b"Hello Bob! Stored blindly while you were offline.".to_vec();
        let payload = EnvelopePayload {
            sender_id: alice_sk.public().to_string(),
            timestamp_ms: 1_735_000_000_000,
            msg_id: "offline-msg-1".to_string(),
            kind: "chat/text".to_string(),
            body: secret_body.clone(),
        };
        let env = seal_envelope(&alice_sk, bob_sk.public(), &payload, 3600).expect("seal");
        let stored_id = SwarmClient::deposit(&alice_ep, swarm_addr.clone(), env.clone())
            .await
            .expect("alice deposit");
        assert_eq!(stored_id, env.id);

        // Idempotent re-deposit returns same id without duplicating count.
        let stored_id_again = SwarmClient::deposit(&alice_ep, swarm_addr.clone(), env.clone())
            .await
            .expect("idempotent deposit");
        assert_eq!(stored_id_again, env.id);

        let stats = SwarmClient::stats(&alice_ep, swarm_addr.clone())
            .await
            .expect("stats");
        assert_eq!(stats.stored_envelopes, 1);
        assert!(stats.stored_bytes > 0);
        let _ = tokio::time::timeout(Duration::from_secs(2), alice_ep.close()).await;

        // 2. Eve (unauthorized third peer) connects:
        //    - Fetching her own mailbox returns 0 envelopes.
        //    - Explicitly requesting Bob's recipient_tag is rejected with Unauthorized.
        //    - Attempting AckDelete with Bob's envelope id deletes 0 envelopes.
        let eve_ep = loopback_endpoint(eve_sk.clone(), vec![]).await;
        let eve_page = SwarmClient::fetch(&eve_ep, swarm_addr.clone(), None, 50)
            .await
            .expect("eve fetch own mailbox");
        assert!(eve_page.envelopes.is_empty());

        let bob_tag = recipient_tag(&bob_sk.public());
        let eve_steal = SwarmClient::fetch_for_tag(&eve_ep, swarm_addr.clone(), bob_tag, None, 50)
            .await;
        assert!(
            matches!(eve_steal, Err(SwarmError::Unauthorized(_))),
            "eve must be rejected when fetching Bob's tag, got {eve_steal:?}"
        );

        let eve_deleted =
            SwarmClient::ack_delete(&eve_ep, swarm_addr.clone(), vec![env.id.clone()])
                .await
                .expect("eve ack_delete");
        assert_eq!(eve_deleted, 0, "eve must not delete Bob's envelopes");
        let _ = tokio::time::timeout(Duration::from_secs(2), eve_ep.close()).await;

        // 3. Bob comes online, fetches from swarm_node, decrypts & verifies Alice's signature.
        let bob_ep = loopback_endpoint(bob_sk.clone(), vec![]).await;
        let bob_page = SwarmClient::fetch(&bob_ep, swarm_addr.clone(), None, 50)
            .await
            .expect("bob fetch");
        assert_eq!(bob_page.envelopes.len(), 1);
        assert!(!bob_page.has_more);

        let fetched_env = &bob_page.envelopes[0];
        let (verified_sender, opened_payload) =
            open_envelope(&bob_sk, fetched_env).expect("bob open_envelope");
        assert_eq!(verified_sender, alice_sk.public());
        assert_eq!(opened_payload, payload);

        // 4. Bob ack-deletes the envelope and verifies his mailbox & node stats are now empty.
        let deleted =
            SwarmClient::ack_delete(&bob_ep, swarm_addr.clone(), vec![fetched_env.id.clone()])
                .await
                .expect("bob ack_delete");
        assert_eq!(deleted, 1);

        let after_page = SwarmClient::fetch(&bob_ep, swarm_addr.clone(), None, 50)
            .await
            .expect("bob fetch after ack");
        assert!(after_page.envelopes.is_empty());

        let after_stats = SwarmClient::stats(&bob_ep, swarm_addr.clone())
            .await
            .expect("stats after ack");
        assert_eq!(after_stats.stored_envelopes, 0);
        assert_eq!(after_stats.stored_bytes, 0);

        let _ = tokio::time::timeout(Duration::from_secs(2), bob_ep.close()).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), swarm_ep.close()).await;
        accept_task.abort();
    }
}
