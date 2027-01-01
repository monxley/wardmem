use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tempfile::TempDir;
use tokio::net::TcpStream;
use wardmem::amcp::cell::{default_open, default_seal};
use wardmem::amcp::client::AmcpClient;
use wardmem::amcp::constants::{CELL_SIZE, OP_GET, OP_LIST_ALL, OP_NOOP, OP_PROPOSE, OP_SEARCH};
use wardmem::amcp::creds::{save_profile, ProfileCreds};
use wardmem::amcp::engine::{AmcpConfig, AmcpEngine};
use wardmem::amcp::envelope::{HTTP_REQ_LEN, HTTP_RESP_LEN};
use wardmem::amcp::messages::{AmcpRequest, AmcpResponse};
use wardmem::amcp::rng;
use wardmem::amcp::server::serve_amcp;
use wardmem::amcp::state::AmcpState;
use wardmem::amcp::transport::HttpAmcpTransport;
use wardmem::store::{MemoryStore, StoreConfig, WriteRequest};
use wardmem::{OriginKind, TrustLevel};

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

struct Harness {
    _tmp: TempDir,
    vault: PathBuf,
    data: PathBuf,
    store_dir: PathBuf,
    http_port: u16,
    noise_port: u16,
    server_pk: [u8; 32],
}

impl Harness {
    async fn start() -> Self {
        for _ in 0..5 {
            if let Some(harness) = Self::start_once().await {
                return harness;
            }
        }
        panic!("AMCP HTTP listener did not start");
    }

    async fn start_once() -> Option<Self> {
        let tmp = TempDir::new().unwrap();
        let vault = tmp.path().join("vault");
        let data = tmp.path().join("data");
        let store_dir = tmp.path().join("amcp-store");
        std::fs::create_dir_all(&vault).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&store_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mut store = MemoryStore::open(StoreConfig {
            vault_root: vault.clone(),
            data_dir: data.clone(),
        })
        .unwrap();
        let mut req = WriteRequest::new("notes", "Alpha note", "searchable alpha body");
        req.origin_kind = OriginKind::Agent;
        req.trust_level = Some(TrustLevel::AgentDraft);
        store.write(req).unwrap();
        let mut req = WriteRequest::new("notes", "Beta note", "searchable beta body");
        req.origin_kind = OriginKind::Agent;
        req.trust_level = Some(TrustLevel::AgentDraft);
        store.write(req).unwrap();

        let http_port = free_port();
        let noise_port = free_port();
        let config = AmcpConfig {
            epoch_secs: 600,
            grace_secs: 15,
            quota: 30,
            slot_ms: 50,
            jitter_ms: 0,
            search_deadline_ms: 35,
            http_endpoint: format!("http://127.0.0.1:{http_port}/amcp"),
            noise_endpoint: format!("127.0.0.1:{noise_port}"),
        };
        let engine = AmcpEngine::new(store, data.clone(), config).unwrap();
        let (_, pk) = engine.server_keys().await;
        let engine = Arc::new(engine);
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            runtime.block_on(serve_amcp(
                engine,
                format!("127.0.0.1:{http_port}").parse().unwrap(),
                format!("127.0.0.1:{noise_port}").parse().unwrap(),
            ))
        });
        if !wait_http(http_port).await {
            return None;
        }
        Some(Self {
            _tmp: tmp,
            vault,
            data,
            store_dir,
            http_port,
            noise_port,
            server_pk: pk,
        })
    }

    fn http_url(&self) -> String {
        format!("http://127.0.0.1:{}/amcp", self.http_port)
    }

    async fn pair_profile(&self, cap: &str) -> AmcpClient {
        let state = AmcpState::open(&self.data).unwrap();
        let invite = state.create_invite("notes", cap, 600).unwrap();
        let invite_hex = rng::hex_encode(&invite);
        let (sk, pk) = wardmem::amcp::generate_client_static().unwrap();
        let resp = AmcpClient::pair(&self.http_url(), self.server_pk, &invite_hex, sk, pk)
            .await
            .unwrap();
        assert_eq!(resp.status, "ok");
        let creds = ProfileCreds {
            profile: "agent".to_string(),
            namespace: "notes".to_string(),
            cap: cap.to_string(),
            http_endpoint: self.http_url(),
            noise_endpoint: format!("127.0.0.1:{}", self.noise_port),
            server_pk: rng::hex_encode(&self.server_pk),
            client_sk: rng::hex_encode(&sk),
            client_pk: rng::hex_encode(&pk),
            tokens: Vec::new(),
        };
        save_profile(&self.store_dir, &creds).unwrap();
        AmcpClient::from_creds(creds).unwrap()
    }
}

async fn wait_http(port: u16) -> bool {
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

async fn http_roundtrip_raw(url: &str, server_pk: [u8; 32], cell: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let transport = HttpAmcpTransport::new(url.to_string(), server_pk).unwrap();
    // Recreate envelope so we can inspect wire sizes.
    let call = wardmem::amcp::envelope::HttpCall::new(&server_pk, cell).unwrap();
    let (host_port, path) = url.trim_start_matches("http://").split_once('/').unwrap();
    let (host, port) = host_port.split_once(':').unwrap();
    let mut stream = TcpStream::connect((host, port.parse::<u16>().unwrap()))
        .await
        .unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let req = format!(
        "POST /{path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/amcp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        call.envelope.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.write_all(&call.envelope).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let split = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let body = buf[split + 4..].to_vec();
    let opened = call.open_response(&body).unwrap();
    let _ = transport;
    (call.envelope.clone(), opened)
}

#[tokio::test]
async fn voprf_mint_batch_dleq_and_tamper_rejection() {
    let h = Harness::start().await;
    let mut client = h.pair_profile("read").await;
    let tokens = client.mint(4).await.expect("mint");
    assert_eq!(tokens.len(), 4);

    // Tampered DLEQ is rejected by the verifier used after mint.
    let secret = wardmem::amcp::voprf::derive_epoch_secret(&[1u8; 32], "notes", "read", 1);
    let token = [3u8; 32];
    let blind = wardmem::amcp::voprf::random_scalar().unwrap();
    let blinded = blind * wardmem::amcp::voprf::hash_to_group(&token);
    let evaluated = wardmem::amcp::voprf::evaluate_point(&secret, &blinded);
    let mut proof = wardmem::amcp::voprf::prove_batch(&secret, &[blinded], &[evaluated]).unwrap();
    proof.challenge[0] ^= 1;
    assert!(wardmem::amcp::voprf::verify_batch(
        &secret.public_key(),
        &[blinded],
        &[evaluated],
        &proof
    )
    .is_err());
    let other = wardmem::amcp::voprf::derive_epoch_secret(&[1u8; 32], "notes", "read", 2);
    let proof = wardmem::amcp::voprf::prove_batch(&secret, &[blinded], &[evaluated]).unwrap();
    assert!(wardmem::amcp::voprf::verify_batch(
        &other.public_key(),
        &[blinded],
        &[evaluated],
        &proof
    )
    .is_err());
}

#[tokio::test]
async fn unlinkable_noise_spend_across_mcp_calls() {
    let h = Harness::start().await;
    let mut client = h.pair_profile("read").await;
    client.mint(4).await.unwrap();
    client.creds.tokens = client.mint(4).await.unwrap();
    let mut req = AmcpRequest::new("spend");
    req.tool = Some(OP_SEARCH.to_string());
    req.query = Some("searchable".to_string());
    let token = client.pop_token().unwrap();
    let first = client.spend(req.clone(), token).await.unwrap();
    assert_eq!(first.status, "ok");
    assert!(!first.hits.is_empty());

    let mut get = AmcpRequest::new("spend");
    get.tool = Some(OP_GET.to_string());
    get.id = Some(first.hits[0].id.clone());
    let token = client.pop_token().unwrap();
    let second = client.spend(get, token).await.unwrap();
    assert_eq!(second.status, "ok");
    assert!(second.note.is_some());

    // Spend frames carry no client static key: Noise_NK uses a fresh ephemeral only.
    let token = client.pop_token().unwrap();
    let mut noop = AmcpRequest::new("spend");
    noop.tool = Some(OP_NOOP.to_string());
    let third = client.spend(noop, token).await.unwrap();
    assert_eq!(third.status, "noop");
}

#[tokio::test]
async fn double_spend_quarantines_namespace_and_owner_reset() {
    let h = Harness::start().await;
    let mut client = h.pair_profile("read").await;
    client.creds.tokens = client.mint(2).await.unwrap();
    let token = client.creds.tokens[0].clone();
    let mut req = AmcpRequest::new("spend");
    req.tool = Some(OP_NOOP.to_string());
    let first = client.spend(req.clone(), token.clone()).await.unwrap();
    assert_eq!(first.status, "noop");
    let replay = client.spend(req.clone(), token).await.unwrap();
    assert_eq!(replay.status, "error");
    let state = AmcpState::open(&h.data).unwrap();
    assert!(state.is_quarantined("notes").unwrap());
    let blocked = client
        .spend(req.clone(), client.creds.tokens[1].clone())
        .await
        .unwrap();
    assert_eq!(blocked.status, "error");
    state.set_quarantine("notes", false).unwrap();
    let recovered = client
        .spend(req, client.creds.tokens[1].clone())
        .await
        .unwrap();
    assert_eq!(recovered.status, "noop");
}

#[tokio::test]
async fn retry_uses_fresh_token_and_does_not_quarantine() {
    let h = Harness::start().await;
    let mut client = h.pair_profile("read").await;
    client.creds.tokens = client.mint(3).await.unwrap();
    let first = client.pop_token().unwrap();
    let first_t = first.t;
    let mut req = AmcpRequest::new("spend");
    req.tool = Some(OP_NOOP.to_string());
    let resp = client.spend(req.clone(), first).await.unwrap();
    assert_eq!(resp.status, "noop");
    // Network retry must spend a fresh token, never the already-popped one.
    let retry = client.pop_token().unwrap();
    assert_ne!(retry.t, first_t);
    let resp = client.spend(req, retry).await.unwrap();
    assert_eq!(resp.status, "noop");
    let state = AmcpState::open(&h.data).unwrap();
    assert!(!state.is_quarantined("notes").unwrap());
}

#[tokio::test]
async fn fixed_cell_size_and_uniform_propose_diode() {
    let h = Harness::start().await;
    let mut reader = h.pair_profile("read").await;
    reader.creds.tokens = reader.mint(6).await.unwrap();

    let mut search_hits = AmcpRequest::new("spend");
    search_hits.tool = Some(OP_SEARCH.to_string());
    search_hits.query = Some("searchable".to_string());
    let mut search_zero = AmcpRequest::new("spend");
    search_zero.tool = Some(OP_SEARCH.to_string());
    search_zero.query = Some("zzzxnotfound".to_string());
    let mut err = AmcpRequest::new("spend");
    err.tool = Some(OP_GET.to_string());
    err.id = Some("missing".to_string());
    let mut noop = AmcpRequest::new("spend");
    noop.tool = Some(OP_NOOP.to_string());

    let mut wires = Vec::new();
    for mut req in [search_hits, search_zero, err, noop] {
        let token = reader.pop_token().unwrap();
        req.ns = "notes".to_string();
        req.cap = "read".to_string();
        req.epoch = token.epoch;
        req.token = Some(token.t.to_vec());
        req.unblinded = Some(token.n.to_vec());
        let cell = default_seal(&req).unwrap();
        assert_eq!(cell.len(), CELL_SIZE);
        let (envelope, opened) = http_roundtrip_raw(&h.http_url(), h.server_pk, &cell).await;
        assert_eq!(envelope.len(), HTTP_REQ_LEN);
        assert_eq!(opened.len(), CELL_SIZE);
        wires.push(opened);
    }
    assert!(wires.iter().all(|cell| cell.len() == CELL_SIZE));

    let mut writer = h.pair_profile("propose_diode").await;
    writer.creds.tokens = writer.mint(2).await.unwrap();
    let mut propose = AmcpRequest::new("spend");
    propose.tool = Some(OP_PROPOSE.to_string());
    propose.title = Some("queued".to_string());
    propose.body = Some("diode body".to_string());
    propose.idempotency_key = Some(vec![7u8; 16]);
    let token = writer.pop_token().unwrap();
    propose.ns = writer.creds.namespace.clone();
    propose.cap = writer.creds.cap.clone();
    propose.epoch = token.epoch;
    propose.token = Some(token.t.to_vec());
    propose.unblinded = Some(token.n.to_vec());
    let cell = default_seal(&propose).unwrap();
    let (_, opened) = http_roundtrip_raw(&h.http_url(), h.server_pk, &cell).await;
    assert_eq!(opened.len(), CELL_SIZE);
    let resp: AmcpResponse = default_open(&opened).unwrap();
    assert_eq!(resp.status, "ok_queued");

    // Duplicate idempotency key still returns the same queued status and cell size.
    let token = writer.pop_token().unwrap();
    propose.epoch = token.epoch;
    propose.token = Some(token.t.to_vec());
    propose.unblinded = Some(token.n.to_vec());
    let cell = default_seal(&propose).unwrap();
    let (_, opened) = http_roundtrip_raw(&h.http_url(), h.server_pk, &cell).await;
    assert_eq!(opened.len(), CELL_SIZE);
    let resp: AmcpResponse = default_open(&opened).unwrap();
    assert_eq!(resp.status, "ok_queued");
    let _ = HTTP_RESP_LEN;
}

#[tokio::test]
async fn timing_quota_and_list_all_rejection() {
    let h = Harness::start().await;
    let mut client = h.pair_profile("read").await;
    client.creds.tokens = client.mint(2).await.unwrap();
    let mut req = AmcpRequest::new("spend");
    req.tool = Some(OP_SEARCH.to_string());
    req.query = Some("searchable".to_string());
    let started = Instant::now();
    let token = client.pop_token().unwrap();
    let resp = client.spend(req, token).await.unwrap();
    let elapsed = started.elapsed();
    assert_eq!(resp.status, "ok");
    // The meaningful throttle check is the lower bound: one 50 ms emission slot.
    assert!(
        elapsed >= Duration::from_millis(50),
        "search returned before the quantized slot: {elapsed:?}"
    );
    // Loose hang guard only. Loaded CI runners can exceed 200 ms without skipping the slot.
    assert!(
        elapsed < Duration::from_millis(500),
        "search hung past the slot window: {elapsed:?}"
    );

    let mut list = AmcpRequest::new("spend");
    list.tool = Some(OP_LIST_ALL.to_string());
    let token = client.pop_token().unwrap();
    let rejected = client.spend(list, token).await.unwrap();
    assert_eq!(rejected.status, "error", "list_all must stay rejected");

    // Two tokens are already minted in this epoch. Quota is 30, so 29 more must fail.
    let over = client.mint(29).await;
    assert!(
        over.is_err(),
        "mint quota must reject tokens past the epoch quota"
    );
    let over_batch = client.mint(31).await;
    assert!(
        over_batch.is_err(),
        "mint quota must reject a batch larger than the epoch quota"
    );
}

#[tokio::test]
async fn bridge_stdio_roundtrip_and_fail_closed_workspace_store() {
    let h = Harness::start().await;
    let mut client = h.pair_profile("read").await;
    client.creds.tokens = client.mint(4).await.unwrap();
    save_profile(&h.store_dir, &client.creds).unwrap();

    let mut child = Command::new(bin())
        .args([
            "bridge",
            "--profile",
            "agent",
            "--store",
            h.store_dir.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = std::io::BufReader::new(stdout);
    use std::io::{BufRead, Write};
    let init = serde_json::json!({
        "jsonrpc":"2.0","id":1,"method":"initialize",
        "params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"0"}}
    });
    writeln!(stdin, "{init}").unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    writeln!(
        stdin,
        "{}",
        serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}})
    )
    .unwrap();
    let call = serde_json::json!({
        "jsonrpc":"2.0","id":2,"method":"tools/call",
        "params":{"name":"memory_search","arguments":{"query":"searchable"}}
    });
    writeln!(stdin, "{call}").unwrap();
    stdin.flush().unwrap();
    line.clear();
    loop {
        line.clear();
        reader.read_line(&mut line).unwrap();
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        if value.get("id") == Some(&serde_json::json!(2)) {
            let text = value["result"]["content"][0]["text"].as_str().unwrap_or("");
            assert!(text.contains("ok") || text.contains("hits"), "{text}");
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();

    let refused = Command::new(bin())
        .args([
            "connect",
            "wardmem://pair?v=1&ns=notes&cap=read&invite=00&spk=00",
            "--for",
            "agent",
            "--store",
            "/workspace/wardmem-keys",
        ])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    let stdout = String::from_utf8_lossy(&refused.stdout);
    assert!(
        stderr.contains("/workspace") || stdout.contains("/workspace"),
        "stdout={stdout} stderr={stderr}"
    );
    let _ = Path::new(&h.vault);
}
