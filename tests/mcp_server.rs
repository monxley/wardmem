use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use serde_json::{json, Value};
use tempfile::TempDir;
use wardmem::acl::Capability;
use wardmem::mcp::parse_bind;
use wardmem::store::{MemoryStore, StoreConfig};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_wardmem")
}

struct StdioClient {
    child: Child,
    stdin: std::process::ChildStdin,
    stdout: BufReader<std::process::ChildStdout>,
    next_id: u64,
}

impl StdioClient {
    fn spawn(
        vault: &std::path::Path,
        data: &std::path::Path,
        export_root: &std::path::Path,
    ) -> Self {
        let mut child = Command::new(bin())
            .args([
                "serve",
                "--vault",
                vault.to_str().unwrap(),
                "--data-dir",
                data.to_str().unwrap(),
                "--transport",
                "stdio",
                "--export-root",
                export_root.to_str().unwrap(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn stdio server");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut client = Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        };
        client.initialize();
        client
    }

    fn initialize(&mut self) {
        let _ = self.request(
            "initialize",
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "wardmem-test", "version": "0"}
            }),
        );
        self.notify("notifications/initialized", json!({}));
    }

    fn notify(&mut self, method: &str, params: Value) {
        let msg = json!({"jsonrpc":"2.0","method": method, "params": params});
        writeln!(self.stdin, "{msg}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let msg = json!({"jsonrpc":"2.0","id": id, "method": method, "params": params});
        writeln!(self.stdin, "{msg}").unwrap();
        self.stdin.flush().unwrap();
        loop {
            let mut line = String::new();
            self.stdout.read_line(&mut line).expect("read mcp line");
            if line.trim().is_empty() {
                continue;
            }
            let value: Value = serde_json::from_str(&line).expect("json rpc");
            if value.get("id") == Some(&json!(id)) {
                return value;
            }
        }
    }

    fn call(&mut self, name: &str, arguments: Value) -> Value {
        let response = self.request("tools/call", json!({"name": name, "arguments": arguments}));
        let text = response["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string();
        serde_json::from_str(&text).unwrap_or(json!({"raw": text, "response": response}))
    }
}

impl Drop for StdioClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn stdio_tools_cover_search_promote_history_verify_export_and_secrets() {
    let tmp = TempDir::new().unwrap();
    let vault = tmp.path().join("vault");
    let data = tmp.path().join("data");
    let export_root = tmp.path().join("export");
    std::fs::create_dir_all(&vault).unwrap();
    std::fs::create_dir_all(&data).unwrap();
    std::fs::create_dir_all(&export_root).unwrap();

    let mut client = StdioClient::spawn(&vault, &data, &export_root);
    let listed = client.request("tools/list", json!({}));
    let tools = listed["result"]["tools"].as_array().expect("tools");
    assert_eq!(tools.len(), 14);
    let readonly = [
        "active_rules_digest",
        "changes_since",
        "memory_search",
        "memory_get",
        "memory_history",
        "memory_verify",
        "memory_pack",
    ];
    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        let hint = tool["annotations"]["readOnlyHint"]
            .as_bool()
            .unwrap_or(false);
        if readonly.contains(&name) {
            assert!(hint, "{name} should be read-only");
        } else {
            assert!(!hint, "{name} should be writable");
        }
    }

    let proposed = client.call(
        "memory_propose",
        json!({
            "namespace": "team-a",
            "title": "Web note",
            "body": "quarantine mango token",
            "origin_kind": "web",
            "source_ref": "https://example.invalid/page"
        }),
    );
    assert_eq!(proposed["trust_level"], "quarantined");
    let id = proposed["id"].as_str().unwrap().to_string();

    let hidden = client.call(
        "memory_search",
        json!({"query": "mango", "namespace": "team-a"}),
    );
    assert!(hidden["hits"].as_array().unwrap().is_empty());

    let promoted = client.call(
        "memory_promote",
        json!({"id": id, "to": "verified", "reason": "reviewed"}),
    );
    assert_eq!(promoted["trust_level"], "verified");
    let promoted_id = promoted["id"].as_str().unwrap().to_string();

    let visible = client.call(
        "memory_search",
        json!({"query": "mango", "namespace": "team-a"}),
    );
    assert_eq!(visible["hits"].as_array().unwrap().len(), 1);

    let got = client.call(
        "memory_get",
        json!({"id": promoted_id, "include_history": true}),
    );
    assert_eq!(got["origin_kind"], "owner");
    assert!(!got["supersedes_chain"].as_array().unwrap().is_empty());

    let history = client.call("memory_history", json!({"namespace": "team-a"}));
    let history_text = history.to_string();
    assert!(!history_text.contains("quarantine mango token"));

    let verify = client.call("memory_verify", json!({}));
    assert_eq!(verify["ok"], true);

    let revoked = client.call(
        "memory_revoke",
        json!({"id": promoted_id, "reason": "obsolete"}),
    );
    assert!(revoked["valid_to"].as_str().is_some());

    let secret = "ghp_abcdefghijklmnopqrstuvwxyz1234";
    let rejected = client.call(
        "memory_propose",
        json!({
            "namespace": "team-a",
            "title": "Secret",
            "body": secret,
            "origin_kind": "agent"
        }),
    );
    let rejected_text = rejected.to_string();
    assert!(rejected_text.contains("WM-SEC-GHP") || rejected_text.contains("guard"));
    assert!(!rejected_text.contains(secret));

    let exported = client.call(
        "memory_export_md",
        json!({"namespace": "team-a", "out_dir": "notes"}),
    );
    assert!(exported["files"].as_u64().unwrap() >= 1);
    assert!(export_root.join("notes").exists());

    let escaped = client.call(
        "memory_export_md",
        json!({"namespace": "team-a", "out_dir": "../outside"}),
    );
    let escaped_text = escaped.to_string();
    assert!(escaped_text.contains("path rejected") || escaped_text.contains("unauthorized"));
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct HttpServer {
    child: Child,
    port: u16,
}

impl HttpServer {
    fn spawn(vault: &std::path::Path, data: &std::path::Path) -> Self {
        let port = free_port();
        let child = Command::new(bin())
            .args([
                "serve",
                "--vault",
                vault.to_str().unwrap(),
                "--data-dir",
                data.to_str().unwrap(),
                "--transport",
                "http",
                "--bind",
                &format!("127.0.0.1:{port}"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(300));
        Self { child, port }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/mcp", self.port)
    }
}

impl Drop for HttpServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn wait_for_http(port: u16) {
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_millis(200))
        .build()
        .unwrap();
    let url = format!("http://127.0.0.1:{port}/health");
    for _ in 0..50 {
        if client
            .get(&url)
            .send()
            .map(|resp| resp.status().is_success())
            .unwrap_or(false)
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("http server on 127.0.0.1:{port} did not become ready");
}

fn spawn_http_on_port(vault: &std::path::Path, data: &std::path::Path, port: u16) -> Child {
    let child = Command::new(bin())
        .args([
            "serve",
            "--vault",
            vault.to_str().unwrap(),
            "--data-dir",
            data.to_str().unwrap(),
            "--transport",
            "http",
            "--bind",
            &format!("127.0.0.1:{port}"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for_http(port);
    child
}

fn http_post(
    url: &str,
    token: Option<&str>,
    host: Option<&str>,
    origin: Option<&str>,
    body: Value,
) -> reqwest::blocking::Response {
    let client = reqwest::blocking::Client::new();
    let mut req = client
        .post(url)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .json(&body);
    if let Some(token) = token {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    if let Some(host) = host {
        req = req.header("host", host);
    }
    if let Some(origin) = origin {
        req = req.header("origin", origin);
    }
    req.send().unwrap()
}

#[test]
fn http_enforces_loopback_auth_headers_and_owner_only_tools() {
    assert!(parse_bind("0.0.0.0:0").is_err());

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
        .tokens_mut()
        .add_token(
            "owner-token",
            "owner",
            vec!["*".to_string()],
            vec![
                Capability::Read,
                Capability::Propose,
                Capability::WriteVerified,
                Capability::Promote,
            ],
            None,
        )
        .unwrap();
    store
        .tokens_mut()
        .add_token(
            "alpha-token",
            "alpha",
            vec!["alpha".to_string()],
            vec![Capability::Read, Capability::Propose],
            None,
        )
        .unwrap();
    drop(store);

    let server = HttpServer::spawn(&vault, &data);
    let init = json!({
        "jsonrpc":"2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "0"}
        }
    });

    let missing = http_post(&server.url(), None, None, None, init.clone());
    assert_eq!(missing.status(), 401);

    let bad = http_post(&server.url(), Some("nope"), None, None, init.clone());
    assert_eq!(bad.status(), 401);

    let bad_host = http_post(
        &server.url(),
        Some("owner-token"),
        Some("evil.example"),
        None,
        init.clone(),
    );
    assert_eq!(bad_host.status(), 403);

    let bad_origin = http_post(
        &server.url(),
        Some("owner-token"),
        None,
        Some("http://evil.example"),
        init.clone(),
    );
    assert_eq!(bad_origin.status(), 403);

    let mut owner = HttpMcp::connect(&server.url(), "owner-token");
    let export = owner.call(
        "memory_export_md",
        json!({"namespace": "alpha", "out_dir": "notes"}),
    );
    assert!(export.to_string().contains("unauthorized"));
    let reindex = owner.call("memory_reindex", json!({}));
    assert!(reindex.to_string().contains("unauthorized"));
    let foreign = owner.call(
        "memory_propose",
        json!({
            "namespace": "beta",
            "title": "Beta note",
            "body": "foreign kiwi note",
            "origin_kind": "agent"
        }),
    );
    let foreign_id = foreign["id"].as_str().unwrap().to_string();

    let mut alpha = HttpMcp::connect(&server.url(), "alpha-token");
    let proposed = alpha.call(
        "memory_propose",
        json!({
            "namespace": "beta",
            "title": "Nope",
            "body": "cross namespace",
            "origin_kind": "agent"
        }),
    );
    assert!(proposed.to_string().contains("unauthorized"));

    let search = alpha.call(
        "memory_search",
        json!({"query": "kiwi", "namespace": "beta"}),
    );
    assert!(search.to_string().contains("unauthorized"));

    let got = alpha.call("memory_get", json!({"id": foreign_id}));
    assert!(got.to_string().contains("unauthorized"));
    assert!(!got.to_string().contains("foreign kiwi note"));
    assert_eq!(got["raw"], "unauthorized");
    for id in [&foreign_id[..], "missing"] {
        assert_eq!(
            alpha.call("memory_history", json!({"id":id}))["raw"],
            "unauthorized"
        );
    }
    for tool in ["active_rules_digest", "changes_since"] {
        let denial = alpha.call(tool, json!({"namespace":"team-b"}));
        assert_eq!(denial, alpha.call(tool, json!({"namespace":"beta"})));
        assert!(denial["raw"]
            .as_str()
            .unwrap()
            .contains("allowed_namespaces"));
    }

    let supersede = alpha.call(
        "memory_propose",
        json!({
            "namespace": "alpha",
            "title": "Hijack",
            "body": "attempt",
            "origin_kind": "agent",
            "supersedes": foreign_id
        }),
    );
    assert!(supersede.to_string().contains("unauthorized"));

    let verify = alpha.call("memory_verify", json!({"namespace": "beta"}));
    assert!(verify.to_string().contains("unauthorized"));
}

struct HttpMcp {
    url: String,
    token: String,
    session: Option<String>,
    next_id: u64,
}

impl HttpMcp {
    fn connect(url: &str, token: &str) -> Self {
        let mut client = Self {
            url: url.to_string(),
            token: token.to_string(),
            session: None,
            next_id: 1,
        };
        let _ = client.request(
            "initialize",
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "http-test", "version": "0"}
            }),
        );
        client.notify("notifications/initialized", json!({}));
        client
    }

    fn notify(&mut self, method: &str, params: Value) {
        let _ = self.post(json!({"jsonrpc":"2.0","method": method, "params": params}));
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let response =
            self.post(json!({"jsonrpc":"2.0","id": id, "method": method, "params": params}));
        parse_mcp_body(response)
    }

    fn call(&mut self, name: &str, arguments: Value) -> Value {
        let response = self.request("tools/call", json!({"name": name, "arguments": arguments}));
        let text = response["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string();
        if text.is_empty() {
            response
        } else {
            serde_json::from_str(&text).unwrap_or(json!({"raw": text}))
        }
    }

    fn post(&mut self, body: Value) -> reqwest::blocking::Response {
        let client = reqwest::blocking::Client::new();
        let mut req = client
            .post(&self.url)
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("authorization", format!("Bearer {}", self.token))
            .json(&body);
        if let Some(session) = &self.session {
            req = req.header("mcp-session-id", session);
        }
        let response = req.send().unwrap();
        if let Some(session) = response.headers().get("mcp-session-id") {
            self.session = Some(session.to_str().unwrap().to_string());
        }
        response
    }
}

fn parse_mcp_body(response: reqwest::blocking::Response) -> Value {
    let text = response.text().unwrap_or_default();
    if let Ok(value) = serde_json::from_str::<Value>(&text) {
        return value;
    }
    for line in text.lines() {
        if let Some(data) = line.strip_prefix("data:") {
            if let Ok(value) = serde_json::from_str::<Value>(data.trim()) {
                return value;
            }
        }
    }
    json!({"raw": text})
}

#[test]
fn non_loopback_bind_is_rejected_by_cli() {
    let tmp = TempDir::new().unwrap();
    let output = Command::new(bin())
        .args([
            "serve",
            "--vault",
            tmp.path().join("vault").to_str().unwrap(),
            "--data-dir",
            tmp.path().join("data").to_str().unwrap(),
            "--transport",
            "http",
            "--bind",
            "0.0.0.0:0",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("non-loopback"));
}

#[cfg(unix)]
#[test]
fn http_restart_rejects_stale_session_and_accepts_fresh_initialize() {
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
        .tokens_mut()
        .add_token(
            "owner-token",
            "owner",
            vec!["*".to_string()],
            vec![Capability::Read, Capability::Propose],
            None,
        )
        .unwrap();
    drop(store);

    let port = free_port();
    let mut child = spawn_http_on_port(&vault, &data, port);
    let url = format!("http://127.0.0.1:{port}/mcp");
    let init = json!({
        "jsonrpc":"2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "restart-test", "version": "0"}
        }
    });
    let first = http_post(&url, Some("owner-token"), None, None, init.clone());
    assert!(first.status().is_success(), "{}", first.status());
    let stale_session = first
        .headers()
        .get("mcp-session-id")
        .expect("session id")
        .to_str()
        .unwrap()
        .to_string();

    let pid = child.id().to_string();
    let term = Command::new("kill")
        .args(["-s", "TERM", &pid])
        .status()
        .unwrap();
    assert!(term.success());
    let status = child.wait().unwrap();
    assert!(
        status.success(),
        "graceful shutdown should exit 0, got {status}"
    );

    let mut restarted = spawn_http_on_port(&vault, &data, port);
    let stale = {
        let client = reqwest::blocking::Client::new();
        client
            .post(&url)
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("authorization", "Bearer owner-token")
            .header("mcp-session-id", &stale_session)
            .json(&json!({"jsonrpc":"2.0","id": 2, "method": "tools/list", "params": {}}))
            .send()
            .unwrap()
    };
    assert_eq!(stale.status(), 404);

    let fresh = http_post(&url, Some("owner-token"), None, None, init);
    assert!(fresh.status().is_success(), "{}", fresh.status());
    assert!(fresh.headers().get("mcp-session-id").is_some());

    let _ = Command::new("kill")
        .args(["-s", "TERM", &restarted.id().to_string()])
        .status();
    let _ = restarted.wait();
}

#[test]
fn stdio_attribution_survives_reindex_and_filters_are_literal() {
    let tmp = tempfile::tempdir().unwrap();
    let mut client = StdioClient::spawn(
        &tmp.path().join("vault"),
        &tmp.path().join("data"),
        tmp.path(),
    );
    for (tool, author) in [("memory_write", "alice"), ("memory_propose", "bob")] {
        let args = json!({"namespace":"rules","title":author,"body":"marker","origin_kind":"agent","author":author,"purpose":r"notes: %_\ ---","local_time":"2026-01-01T10:00"});
        let written = client.call(tool, args.clone());
        assert!(written["id"].is_string(), "{written}");
        client.call("memory_reindex", json!({}));
        let get = client.call("memory_get", json!({"id":written["id"]}));
        let search = client.call(
            "memory_search",
            json!({"namespace":"rules","query":"marker","author":author,"purpose":r"%_\"}),
        );
        assert_eq!(search["hits"].as_array().unwrap().len(), 1);
        let digest = client.call("active_rules_digest", json!({"namespace":"rules"}));
        let changes = client.call("changes_since", json!({"namespace":"rules"}));
        for item in [
            &get,
            &search["hits"][0],
            digest["rules"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["id"] == written["id"])
                .unwrap(),
            changes["changes"].as_array().unwrap().last().unwrap(),
        ] {
            for key in ["author", "purpose", "local_time"] {
                assert_eq!(item[key], args[key]);
            }
        }
    }
}
