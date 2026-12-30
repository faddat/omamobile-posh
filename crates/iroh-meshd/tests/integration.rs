use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use iroh_meshd::{
    CHUNK_SIZE, IpcRequest, MeshConfig, MeshEvent, MeshNode, MessageDirection, MessageStatus,
    ShareCard, TransferState, compute_file_blake3, ipc_call, random_hex, safety_number,
};
use iroh_transport::PrivacyPolicy;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let hex = random_hex(8).expect("random hex");
        let dir = std::env::temp_dir().join(format!("iroh-meshd-it-{label}-{hex}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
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

fn loopback_config(dir: &Path, name: &str, passphrase: Option<&str>) -> MeshConfig {
    let mut cfg = MeshConfig::new(dir);
    cfg.display_name = name.to_string();
    cfg.passphrase = passphrase.map(ToOwned::to_owned);
    cfg.enable_relay = false;
    cfg.enable_lan_discovery = false;
    cfg.enable_swarm_server = false;
    cfg.privacy_policy = PrivacyPolicy::CascadeAll;
    cfg
}

#[test]
fn safety_number_symmetry_and_share_card_roundtrip() {
    let sk_a = iroh::SecretKey::generate();
    let sk_b = iroh::SecretKey::generate();
    let a = sk_a.public();
    let b = sk_b.public();

    let sn1 = safety_number(&a, &b);
    let sn2 = safety_number(&b, &a);
    assert_eq!(sn1, sn2);
    assert_eq!(sn1.split(' ').count(), 12);
    assert_eq!(sn1.chars().filter(|c| c.is_ascii_digit()).count(), 60);

    let card = ShareCard {
        version: ShareCard::CURRENT_VERSION,
        endpoint_id: a.to_string(),
        display_name: "Pixel 8a".to_string(),
        direct_addrs: vec!["127.0.0.1:42420".to_string()],
        relay_url: Some("https://relay.example.org/".to_string()),
        swarm_nodes: vec![b.to_string()],
    };
    let uri = card.encode_uri();
    assert!(uri.starts_with("omesh://peer/"));
    let decoded = ShareCard::decode_uri(&uri).expect("decode share URI");
    assert_eq!(decoded, card);

    // Raw 64-hex EndpointId fallback also works cleanly.
    let raw = ShareCard::decode_uri(&b.to_string()).expect("decode raw EndpointId");
    assert_eq!(raw.endpoint_id, b.to_string());
}

#[tokio::test]
async fn live_two_peer_chat_and_encrypted_persistence() {
    let tmp_a = TempDir::new("chat-a");
    let tmp_b = TempDir::new("chat-b");

    let secret_msg_1 = "ALPHA_CONFIDENTIAL_CHAT_MESSAGE_99112233";
    let secret_msg_2 = "BRAVO_ENCRYPTED_REPLY_PAYLOAD_44556677";

    let (alice_id, bob_id);
    {
        let alice = MeshNode::start(loopback_config(
            tmp_a.path(),
            "Alice",
            Some("alice-passphrase"),
        ))
        .await
        .expect("start alice");
        let bob = MeshNode::start(loopback_config(
            tmp_b.path(),
            "Bob",
            Some("bob-passphrase"),
        ))
        .await
        .expect("start bob");

        alice_id = alice.endpoint_id();
        bob_id = bob.endpoint_id();

        let alice_uri = alice.share_card().encode_uri();
        let bob_uri = bob.share_card().encode_uri();

        let c_bob = alice
            .add_contact(&bob_uri, Some("Bob"))
            .expect("alice add bob");
        let c_alice = bob
            .add_contact(&alice_uri, Some("Alice"))
            .expect("bob add alice");
        assert_eq!(c_bob.safety_number, c_alice.safety_number);

        let sent1 = alice
            .send_text(&bob_id.to_string(), secret_msg_1)
            .await
            .expect("alice send_text");
        assert_eq!(sent1.status, MessageStatus::Delivered);
        assert_eq!(sent1.direction, MessageDirection::Outgoing);

        let sent2 = bob
            .send_text(&alice_id.to_string(), secret_msg_2)
            .await
            .expect("bob send_text");
        assert_eq!(sent2.status, MessageStatus::Delivered);

        // Wait briefly for receiver persistence (DeliveryAck is sent after store.save_message,
        // so history is already durable, but assert right away).
        let bob_hist = bob
            .list_messages(&alice_id.to_string(), None)
            .expect("bob list_messages");
        assert_eq!(bob_hist.len(), 2);
        assert_eq!(bob_hist[0].text, secret_msg_1);
        assert_eq!(bob_hist[1].text, secret_msg_2);

        alice.shutdown().await;
        bob.shutdown().await;
    }

    // Verify ZERO plaintext message contents appear anywhere on disk in either vault!
    for dir in [tmp_a.path(), tmp_b.path()] {
        let mut files = Vec::new();
        walk_files(dir, &mut files);
        assert!(!files.is_empty(), "expected encrypted vault files on disk");
        for f in files {
            let raw = fs::read(&f).expect("read vault file");
            for secret in [secret_msg_1.as_bytes(), secret_msg_2.as_bytes()] {
                assert!(
                    !raw.windows(secret.len()).any(|w| w == secret),
                    "plaintext leaked on disk in {}",
                    f.display()
                );
            }
        }
    }

    // Reopen both nodes from their encrypted vaults and verify identity & full history persist!
    let alice_reopened = MeshNode::start(loopback_config(
        tmp_a.path(),
        "Alice",
        Some("alice-passphrase"),
    ))
    .await
    .expect("reopen alice");
    let bob_reopened = MeshNode::start(loopback_config(
        tmp_b.path(),
        "Bob",
        Some("bob-passphrase"),
    ))
    .await
    .expect("reopen bob");

    assert_eq!(alice_reopened.endpoint_id(), alice_id);
    assert_eq!(bob_reopened.endpoint_id(), bob_id);

    let alice_hist = alice_reopened
        .list_messages(&bob_id.to_string(), None)
        .expect("alice reopened history");
    assert_eq!(alice_hist.len(), 2);
    assert_eq!(alice_hist[0].text, secret_msg_1);
    assert_eq!(alice_hist[1].text, secret_msg_2);

    let bob_hist = bob_reopened
        .list_messages(&alice_id.to_string(), None)
        .expect("bob reopened history");
    assert_eq!(bob_hist.len(), 2);
    assert_eq!(bob_hist[0].text, secret_msg_1);
    assert_eq!(bob_hist[1].text, secret_msg_2);

    alice_reopened.shutdown().await;
    bob_reopened.shutdown().await;
}

#[tokio::test]
async fn live_resumable_blake3_file_transfer() {
    let tmp_a = TempDir::new("file-a");
    let tmp_b = TempDir::new("file-b");
    let tmp_src = TempDir::new("file-src");

    // Build a ~1.1 MiB binary file (5 chunks at 256 KiB).
    let file_len = 1_150_000usize;
    let payload: Vec<u8> = (0..file_len)
        .map(|i| ((i.wrapping_mul(31).wrapping_add(i >> 8)) & 0xFF) as u8)
        .collect();
    let src_path = tmp_src.path().join("firmware_update.bin");
    fs::write(&src_path, &payload).expect("write source binary");

    let (expected_root, expected_size, expected_chunks) =
        compute_file_blake3(&src_path, CHUNK_SIZE).expect("hash source file");
    assert_eq!(expected_size, file_len as u64);
    assert_eq!(expected_chunks, 5);

    let alice = MeshNode::start(loopback_config(tmp_a.path(), "Alice", None))
        .await
        .expect("start alice");
    let bob = MeshNode::start(loopback_config(tmp_b.path(), "Bob", None))
        .await
        .expect("start bob");

    let bob_uri = bob.share_card().encode_uri();
    alice.add_contact(&bob_uri, Some("Bob")).expect("add bob");

    // Simulate a previous interrupted transfer: pre-populate the first 2 verified chunks
    // (chunks 0 and 1) into Bob's encrypted vault under `transfer_id`.
    let transfer_id = "resume-transfer-001".to_string();
    bob.store()
        .put_transfer_chunk(&transfer_id, 0, &payload[0..CHUNK_SIZE])
        .expect("pre-seed chunk 0");
    bob.store()
        .put_transfer_chunk(&transfer_id, 1, &payload[CHUNK_SIZE..CHUNK_SIZE * 2])
        .expect("pre-seed chunk 1");

    // Subscribe to Alice's transfer events to prove Alice resumes at chunk 2 (skipping 0 & 1).
    let mut alice_events = alice.subscribe();

    let completed = alice
        .send_file_with_transfer_id(&bob.endpoint_id().to_string(), &src_path, transfer_id.clone())
        .await
        .expect("resumable send_file");

    assert_eq!(completed.state, TransferState::Completed);
    assert_eq!(completed.completed_chunks, 5);
    assert_eq!(completed.blake3_root, expected_root);

    // Inspect recorded Transferring progress snapshots emitted by Alice.
    let mut transferring_counts = Vec::new();
    while let Ok(ev) = alice_events.try_recv() {
        if let MeshEvent::Transfer(t) = ev
            && t.transfer_id == transfer_id
            && t.state == TransferState::Transferring
        {
            transferring_counts.push(t.completed_chunks);
        }
    }
    assert_eq!(
        transferring_counts,
        vec![2, 3, 4, 5],
        "sender must resume directly from chunk 2 without re-sending chunks 0 or 1"
    );

    // Verify Bob's persisted transfer record and exact received file on disk.
    let bob_transfer = bob
        .get_transfer(&transfer_id)
        .expect("get bob transfer")
        .expect("bob transfer record");
    assert_eq!(bob_transfer.state, TransferState::Completed);
    let received_path = PathBuf::from(
        bob_transfer
            .local_path
            .expect("bob transfer must record local_path"),
    );
    let received_bytes = fs::read(&received_path).expect("read received file");
    assert_eq!(received_bytes, payload);
    let (recv_root, _, _) =
        compute_file_blake3(&received_path, CHUNK_SIZE).expect("hash received file");
    assert_eq!(recv_root, expected_root);

    // Staged encrypted chunks must be cleaned up after finalization.
    assert!(
        bob.store()
            .vault()
            .list_blob_chunks(&transfer_id)
            .expect("list chunks")
            .is_empty()
    );

    alice.shutdown().await;
    bob.shutdown().await;
}

#[tokio::test]
async fn live_offline_blind_swarm_delivery() {
    let tmp_a = TempDir::new("swarm-a");
    let tmp_b = TempDir::new("swarm-b");
    let tmp_c = TempDir::new("swarm-c");

    // Start Peer C as a blind swarm mailbox server.
    let mut cfg_c = loopback_config(tmp_c.path(), "Carol-Swarm", None);
    cfg_c.enable_swarm_server = true;
    let carol = MeshNode::start(cfg_c).await.expect("start carol swarm");
    let carol_uri = carol.share_card().encode_uri();
    assert!(carol.status().swarm_enabled);

    // Start Peer A and Peer B, both pointing at Carol as their blind swarm mailbox.
    let alice = MeshNode::start(loopback_config(tmp_a.path(), "Alice", None))
        .await
        .expect("start alice");
    alice.add_swarm_node(&carol_uri).expect("alice add swarm");

    let bob_uri;
    let bob_id;
    {
        let bob = MeshNode::start(loopback_config(tmp_b.path(), "Bob", None))
            .await
            .expect("start bob");
        bob.add_swarm_node(&carol_uri).expect("bob add swarm");
        bob_uri = bob.share_card().encode_uri();
        bob_id = bob.endpoint_id();

        // Bob now goes completely offline!
        bob.shutdown().await;
    }

    // Alice adds Bob and sends a confidential message while Bob is offline.
    alice.add_contact(&bob_uri, Some("Bob")).expect("alice add bob");
    let offline_secret = "OFFLINE_BLIND_SWARM_SECRET_MESSAGE_778899";
    let sent = alice
        .send_text(&bob_id.to_string(), offline_secret)
        .await
        .expect("alice send while bob offline");
    assert_eq!(
        sent.status,
        MessageStatus::SwarmStored,
        "message must be sealed and deposited to Carol's blind swarm mailbox"
    );

    // Verify Carol holds 1 envelope and ZERO plaintext exists in Carol's disk vault!
    let stats_before = carol.status().swarm_stats.expect("swarm stats");
    assert_eq!(stats_before.stored_envelopes, 1);

    let mut carol_files = Vec::new();
    walk_files(tmp_c.path(), &mut carol_files);
    for f in carol_files {
        let raw = fs::read(&f).expect("read carol vault file");
        assert!(
            !raw.windows(offline_secret.len())
                .any(|w| w == offline_secret.as_bytes()),
            "swarm server leaked plaintext in {}",
            f.display()
        );
    }

    // Bob comes back online and syncs from Carol's blind swarm mailbox!
    let bob_restarted = MeshNode::start(loopback_config(tmp_b.path(), "Bob", None))
        .await
        .expect("restart bob");
    assert_eq!(bob_restarted.endpoint_id(), bob_id);

    let synced = bob_restarted
        .sync_swarm_now()
        .await
        .expect("bob sync_swarm_now");
    assert_eq!(synced.len(), 1);
    assert_eq!(synced[0].peer_id, alice.endpoint_id().to_string());
    assert_eq!(synced[0].text, offline_secret);
    assert_eq!(synced[0].direction, MessageDirection::Incoming);

    // Verify Carol's mailbox is now empty after Bob ack-deleted the envelope.
    let stats_after = carol.status().swarm_stats.expect("swarm stats after ack");
    assert_eq!(stats_after.stored_envelopes, 0);

    alice.shutdown().await;
    bob_restarted.shutdown().await;
    carol.shutdown().await;
}

#[tokio::test]
async fn live_pure_iroh_file_ticket_drop_and_grab() {
    let tmp_a = TempDir::new("drop-a");
    let tmp_b = TempDir::new("drop-b");
    let tmp_src = TempDir::new("drop-src");
    let tmp_dst = TempDir::new("drop-dst");

    let payload: Vec<u8> = (0..620_000usize)
        .map(|i| ((i.wrapping_mul(17) ^ (i >> 5)) & 0xFF) as u8)
        .collect();
    let src_path = tmp_src.path().join("omamobile_release.tar.gz");
    fs::write(&src_path, &payload).expect("write drop source");
    let (expected_root, _, _) = compute_file_blake3(&src_path, CHUNK_SIZE).expect("hash drop src");

    let alice = MeshNode::start(loopback_config(tmp_a.path(), "Alice", None))
        .await
        .expect("start alice");
    let bob = MeshNode::start(loopback_config(tmp_b.path(), "Bob", None))
        .await
        .expect("start bob");

    let ticket = alice
        .create_file_drop(&src_path)
        .expect("alice create_file_drop");
    assert!(ticket.uri.starts_with("omesh://file/"));
    assert_eq!(ticket.blake3_root, expected_root);
    // Ensure sender's local_path is never leaked inside the shareable URI!
    assert!(!ticket.uri.contains("drop-src"));

    let grabbed = bob
        .grab_file_drop(&ticket.uri, Some(tmp_dst.path().to_path_buf()))
        .await
        .expect("bob grab_file_drop");
    assert_eq!(grabbed.state, TransferState::Completed);
    assert_eq!(grabbed.blake3_root, expected_root);

    let out_path = PathBuf::from(grabbed.local_path.expect("grabbed local_path"));
    let out_bytes = fs::read(&out_path).expect("read grabbed file");
    assert_eq!(out_bytes, payload);
    let (actual_root, _, _) = compute_file_blake3(&out_path, CHUNK_SIZE).expect("hash grabbed");
    assert_eq!(actual_root, expected_root);

    alice.shutdown().await;
    bob.shutdown().await;
}

#[tokio::test]
async fn unix_socket_ipc_status_and_handoff() {
    let tmp = TempDir::new("ipc");
    let sock_path = tmp.path().join("meshd.sock");

    let mut cfg = loopback_config(tmp.path(), "IPC-Node", None);
    cfg.unix_socket = Some(sock_path.clone());
    let node = MeshNode::start(cfg).await.expect("start node with IPC");

    // Verify socket exists with strict 0600 Unix permissions.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&sock_path)
            .expect("stat unix socket")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "IPC Unix socket must be mode 0600");
    }

    // 1. Test `status` IPC command.
    let status_resp = tokio::time::timeout(
        Duration::from_secs(3),
        ipc_call(&sock_path, &IpcRequest::Status),
    )
    .await
    .expect("status IPC timeout")
    .expect("status IPC call");
    assert!(status_resp.ok, "status response must succeed: {status_resp:?}");
    let status_data = status_resp.data.expect("status data");
    assert_eq!(
        status_data["endpoint_id"].as_str(),
        Some(node.endpoint_id().to_string().as_str())
    );
    assert_eq!(status_data["display_name"].as_str(), Some("IPC-Node"));

    // 2. Test `handoff` IPC command (simulating NetworkManager 90-omesh-handoff hook).
    let handoff_resp = tokio::time::timeout(
        Duration::from_secs(3),
        ipc_call(
            &sock_path,
            &IpcRequest::Handoff {
                interface: Some("wlan0".to_string()),
                action: Some("up".to_string()),
            },
        ),
    )
    .await
    .expect("handoff IPC timeout")
    .expect("handoff IPC call");
    assert!(
        handoff_resp.ok,
        "handoff response must succeed: {handoff_resp:?}"
    );
    let handoff_data = handoff_resp.data.expect("handoff data");
    assert!(
        handoff_data["generation"].as_u64().unwrap_or(0) >= 1,
        "handoff must increment cascade generation"
    );
    assert_eq!(handoff_data["interface"].as_str(), Some("wlan0"));
    assert_eq!(handoff_data["action"].as_str(), Some("up"));

    node.shutdown().await;
    assert!(!sock_path.exists(), "socket file should be removed on shutdown");
}
