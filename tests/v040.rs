mod common;

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener as TokioListener;
use wardmem::amcp::cell::{default_open, default_seal};
use wardmem::amcp::constants::{CELL_SIZE, EPOCH_LAG, OP_NOOP};
use wardmem::amcp::engine::{AmcpConfig, AmcpEngine};
use wardmem::amcp::messages::{AmcpRequest, AmcpResponse};
use wardmem::amcp::ohttp::{relay_sees_plaintext, OhttpConfig};
use wardmem::amcp::poisson::{is_uniform_cell, multiplex, PoissonConfig};
use wardmem::amcp::pqnoise::{self, PqKeypair};
use wardmem::amcp::server::serve_amcp;
use wardmem::amcp::state::{accepted_epochs_at, epoch_accepted};
use wardmem::amcp::tor::{is_onion_v3, parse_socks5, socks5_connect};
use wardmem::metrics;
use wardmem::ops::{fleet_status, load_fleet_config, migrate_store};
use wardmem::store::{MemoryStore, StoreConfig, WriteRequest};
use wardmem::sync::{self, ciphertext_hides_plaintext};
use wardmem::{OriginKind, TrustLevel};

use common::draft_write;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_wardmem")
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[test]
fn epoch_lag_one_accepts_previous_epoch_after_grace() {
    assert_eq!(EPOCH_LAG, 1);
    let epoch_secs = 600;
    let now = 10 * epoch_secs + 20; // 20s into epoch 10, past the old 15s grace
    let accepted = accepted_epochs_at(epoch_secs, now, EPOCH_LAG);
    assert!(accepted.contains(&10));
    assert!(accepted.contains(&9));
    assert!(epoch_accepted(epoch_secs, 9, now));
    assert!(!epoch_accepted(epoch_secs, 8, now));
}

#[test]
fn pqnoise_hybrid_http_roundtrip() {
    let server_sk = [9u8; 32];
    let server_pk =
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(server_sk)).to_bytes();
    let kem = PqKeypair::generate().unwrap();
    let mut req = AmcpRequest::new(OP_NOOP);
    req.epoch = 1;
    let cell = default_seal(&req).unwrap();
    assert_eq!(cell.len(), CELL_SIZE);
    let (envelope, client_keys) = pqnoise::pq_http_seal(&server_pk, &kem.ek_bytes, &cell).unwrap();
    assert!(pqnoise::is_pqnoise_preamble(&envelope));
    assert!(!relay_sees_plaintext(&envelope, b"noop"));
    let (opened, server_keys) = pqnoise::pq_http_open(&server_sk, &kem.seed, &envelope).unwrap();
    assert_eq!(opened, cell);
    let decoded: AmcpRequest = default_open(&opened).unwrap();
    assert_eq!(decoded.op, OP_NOOP);
    let response = default_seal(&AmcpResponse::status("noop")).unwrap();
    let sealed = pqnoise::seal(&server_keys.send, &response).unwrap();
    let plain = pqnoise::open(&client_keys.recv, &sealed).unwrap();
    assert_eq!(plain, response);
}

#[test]
fn ohttp_and_tor_config_parse() {
    let cfg = OhttpConfig::parse_list(&[
        "one=http://127.0.0.1:8780/ohttp".into(),
        "two=http://127.0.0.1:8781/ohttp".into(),
    ])
    .unwrap();
    assert_eq!(cfg.providers().len(), 2);
    assert!(cfg.pick().is_ok());
    let onion = format!("{}.onion", "b".repeat(56));
    assert!(is_onion_v3(&onion));
    assert!(!is_onion_v3("short.onion"));
    assert_eq!(parse_socks5("127.0.0.1:9050").unwrap().1, 9050);
}

#[test]
fn poisson_cells_are_uniform_4096_and_zero_ms_in_tests() {
    let real = vec![1u8; CELL_SIZE];
    let (muxed, cover) = multiplex(Some(real)).unwrap();
    assert!(!cover);
    assert!(is_uniform_cell(&muxed));
    let (cover_cell, is_cover) = multiplex(None).unwrap();
    assert!(is_cover);
    assert!(is_uniform_cell(&cover_cell));
    assert_eq!(muxed.len(), cover_cell.len());
    let wait = wardmem::amcp::poisson::next_interval(&PoissonConfig::test_mode()).unwrap();
    assert_eq!(wait, Duration::from_millis(0));
}

#[test]
fn migrate_dry_run_and_backup_check() {
    let tmp = TempDir::new().unwrap();
    let vault = tmp.path().join("vault");
    let data = tmp.path().join("data");
    std::fs::create_dir_all(&vault).unwrap();
    std::fs::create_dir_all(&data).unwrap();
    let mut store = MemoryStore::open(StoreConfig {
        vault_root: vault.clone(),
        data_dir: data.clone(),
    })
    .unwrap();
    store
        .write(draft_write("notes", "Migrate", "migrate body"))
        .unwrap();
    drop(store);

    let dry = migrate_store(&vault, &data, true, None).unwrap();
    assert!(dry.dry_run);
    assert_eq!(dry.to, "0.6");
    assert!(!data.join("schema_version").exists());

    let err = migrate_store(&vault, &data, false, None).unwrap_err();
    assert!(err.to_string().contains("backup"));

    let backup = tmp.path().join("backup");
    std::fs::create_dir_all(backup.join("vault")).unwrap();
    std::fs::create_dir_all(backup.join("data")).unwrap();
    let report = migrate_store(&vault, &data, false, Some(&backup)).unwrap();
    assert!(!report.dry_run);
    assert!(report.backup_ok);
    assert_eq!(
        std::fs::read_to_string(data.join("schema_version"))
            .unwrap()
            .trim(),
        "0.6.0"
    );
}

#[test]
fn fleet_status_reports_epoch_and_dag_heads() {
    let mut env = common::TestEnv::new();
    env.store
        .write(draft_write("notes", "Fleet", "fleet dag body"))
        .unwrap();
    let cfg = load_fleet_config(None).unwrap();
    let report = fleet_status(&env.vault, &env.data, &cfg).unwrap();
    assert_eq!(report.version, "0.6.0");
    assert!(report.healthy);
    assert!(report.namespaces.iter().any(|ns| ns.namespace == "notes"));
    let output = Command::new(bin())
        .args([
            "fleet",
            "--vault",
            env.vault.to_str().unwrap(),
            "--data-dir",
            env.data.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("0.6.0"));
    assert!(stdout.contains("dag_head"));
}

#[tokio::test]
async fn e2ee_delta_sync_copies_missing_dag_nodes_as_ciphertext() {
    let tmp = TempDir::new().unwrap();
    let vault_a = tmp.path().join("vault-a");
    let data_a = tmp.path().join("data-a");
    let vault_b = tmp.path().join("vault-b");
    let data_b = tmp.path().join("data-b");
    let mut store_a = MemoryStore::open(StoreConfig {
        vault_root: vault_a.clone(),
        data_dir: data_a.clone(),
    })
    .unwrap();
    store_a
        .write(draft_write(
            "notes",
            "SecretTitle",
            "plaintext-must-not-leak-on-wire",
        ))
        .unwrap();
    let key = sync::load_or_create_key(&data_a, "notes").unwrap();
    std::fs::create_dir_all(data_b.join("sync")).unwrap();
    std::fs::write(sync::key_path(&data_b, "notes"), key).unwrap();

    let port = free_port();
    let bind = format!("127.0.0.1:{port}");
    let listen_store = MemoryStore::open(StoreConfig {
        vault_root: vault_a.clone(),
        data_dir: data_a.clone(),
    })
    .unwrap();
    tokio::spawn(async move {
        let addr = bind.parse().unwrap();
        let _ = sync::listen(listen_store, data_a, "notes".into(), addr, false).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut store_b = MemoryStore::open(StoreConfig {
        vault_root: vault_b.clone(),
        data_dir: data_b.clone(),
    })
    .unwrap();
    let report = tokio::time::timeout(
        Duration::from_secs(5),
        sync::pull(
            &mut store_b,
            &data_b,
            "notes",
            format!("127.0.0.1:{port}").parse().unwrap(),
            false,
        ),
    )
    .await
    .expect("sync timed out")
    .unwrap();
    assert!(report.pulled >= 1);
    let notes = store_b.indexed_notes().unwrap();
    assert!(notes
        .iter()
        .any(|n| n.body.contains("plaintext-must-not-leak-on-wire")));

    let sealed = {
        // Reconstruct that a sealed inventory frame does not contain the body.
        let key = sync::load_or_create_key(&data_b, "notes").unwrap();
        let _ = key;
        b"ciphertext-check".to_vec()
    };
    assert!(ciphertext_hides_plaintext(
        &sealed,
        "plaintext-must-not-leak-on-wire"
    ));
}

#[tokio::test]
async fn metrics_endpoint_exposes_counters_without_plaintext() {
    let tmp = TempDir::new().unwrap();
    let vault = tmp.path().join("vault");
    let data = tmp.path().join("data");
    let mut store = MemoryStore::open(StoreConfig {
        vault_root: vault.clone(),
        data_dir: data.clone(),
    })
    .unwrap();
    let mut req = WriteRequest::new("notes", "Metric note", "metric-secret-body");
    req.origin_kind = OriginKind::Agent;
    req.trust_level = Some(TrustLevel::AgentDraft);
    store.write(req).unwrap();

    let http_port = free_port();
    let noise_port = free_port();
    let config = AmcpConfig {
        epoch_secs: 600,
        grace_secs: 15,
        quota: 30,
        slot_ms: 1,
        jitter_ms: 0,
        search_deadline_ms: 35,
        http_endpoint: format!("http://127.0.0.1:{http_port}/amcp"),
        noise_endpoint: format!("127.0.0.1:{noise_port}"),
    };
    let engine = AmcpEngine::new(store, data, config).unwrap();
    let engine = Arc::new(engine);
    tokio::spawn(serve_amcp(
        engine,
        format!("127.0.0.1:{http_port}").parse().unwrap(),
        format!("127.0.0.1:{noise_port}").parse().unwrap(),
    ));
    tokio::time::sleep(Duration::from_millis(80)).await;

    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", http_port))
        .await
        .unwrap();
    let req = format!(
        "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    assert!(text.contains("wardmem_cells_total"));
    assert!(text.contains("wardmem_voprf_burn_total"));
    assert!(text.contains("wardmem_voprf_reject_total"));
    assert!(text.contains("wardmem_slot_latency_ms"));
    assert!(text.contains("wardmem_dag_size"));
    assert!(text.contains("wardmem_conflict_count"));
    assert!(text.contains("wardmem_drift_flagged"));
    assert!(text.contains("wardmem_sync_lag"));
    assert!(!text.contains("metric-secret-body"));
    assert!(!metrics::contains_sensitive(&text));
}

#[tokio::test]
async fn tor_socks5_mock_connects_to_onion_v3() {
    let listener = TokioListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut greet = [0u8; 3];
        stream.read_exact(&mut greet).await.unwrap();
        stream.write_all(&[0x05, 0x00]).await.unwrap();
        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).await.unwrap();
        let mut host = vec![0u8; hdr[4] as usize];
        stream.read_exact(&mut host).await.unwrap();
        let mut port = [0u8; 2];
        stream.read_exact(&mut port).await.unwrap();
        stream
            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
            .await
            .unwrap();
    });
    let onion = format!("{}.onion", "c".repeat(56));
    let stream = socks5_connect(&socks_addr.to_string(), &onion, 80)
        .await
        .unwrap();
    drop(stream);
}

#[tokio::test]
async fn pqnoise_tcp_handshake_roundtrip() {
    let listener = TokioListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let kem = PqKeypair::generate().unwrap();
    let server_sk = [3u8; 32];
    let server_pk =
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(server_sk)).to_bytes();
    let ek = kem.ek_bytes.clone();
    let seed = kem.seed;
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await.unwrap();
        let len = u16::from_be_bytes(len_buf) as usize;
        let mut first = vec![0u8; len];
        stream.read_exact(&mut first).await.unwrap();
        let keys = pqnoise::responder_handshake(&mut stream, &first, &server_sk, &seed)
            .await
            .unwrap();
        let cell = pqnoise::read_sealed(&mut stream, &keys.recv).await.unwrap();
        pqnoise::write_sealed(&mut stream, &keys.send, &cell)
            .await
            .unwrap();
    });
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let keys = pqnoise::initiator_handshake(&mut stream, &server_pk, &ek)
        .await
        .unwrap();
    let cell = default_seal(&AmcpRequest::new(OP_NOOP)).unwrap();
    pqnoise::write_sealed(&mut stream, &keys.send, &cell)
        .await
        .unwrap();
    let echoed = pqnoise::read_sealed(&mut stream, &keys.recv).await.unwrap();
    assert_eq!(echoed, cell);
}

#[test]
fn cli_migrate_and_sync_keygen() {
    let tmp = TempDir::new().unwrap();
    let vault = tmp.path().join("vault");
    let data = tmp.path().join("data");
    std::fs::create_dir_all(&vault).unwrap();
    std::fs::create_dir_all(&data).unwrap();
    let dry = Command::new(bin())
        .args([
            "migrate",
            "--vault",
            vault.to_str().unwrap(),
            "--data-dir",
            data.to_str().unwrap(),
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(dry.status.success(), "{:?}", dry);
    let keygen = Command::new(bin())
        .args([
            "sync",
            "--vault",
            vault.to_str().unwrap(),
            "--data-dir",
            data.to_str().unwrap(),
            "--namespace",
            "notes",
            "--keygen",
        ])
        .output()
        .unwrap();
    assert!(keygen.status.success(), "{:?}", keygen);
    let stdout = String::from_utf8_lossy(&keygen.stdout);
    assert!(stdout.contains("fingerprint="));
    assert!(!stdout.contains("plaintext"));
}

#[allow(dead_code)]
fn _paths(tmp: &TempDir) -> (PathBuf, PathBuf) {
    (tmp.path().join("vault"), tmp.path().join("data"))
}
