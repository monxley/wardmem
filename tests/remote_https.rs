use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::time::Duration;

use serde_json::json;
use tempfile::TempDir;
use wardmem::acl::Capability;
use wardmem::mcp::{parse_allowed_host, parse_allowed_origin, parse_bind};
use wardmem::store::{MemoryStore, StoreConfig};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_wardmem")
}

#[test]
fn allowed_host_and_origin_are_validated_strictly() {
    assert!(parse_allowed_host("wardmem.example.com").is_ok());
    assert!(parse_allowed_host("wardmem.example.com:443").is_ok());
    assert!(parse_allowed_host("*.example.com").is_err());
    assert!(parse_allowed_host("user@wardmem.example.com").is_err());
    assert!(parse_allowed_host("wardmem.example.com/path").is_err());
    assert!(parse_allowed_host("").is_err());

    assert!(parse_allowed_origin("https://wardmem.example.com").is_ok());
    assert!(parse_allowed_origin("https://wardmem.example.com:443").is_ok());
    assert!(parse_allowed_origin("https://*.example.com").is_err());
    assert!(parse_allowed_origin("https://user@wardmem.example.com").is_err());
    assert!(parse_allowed_origin("wardmem.example.com").is_err());
    assert!(parse_allowed_origin("https://wardmem.example.com/mcp").is_err());
}

#[test]
fn http_serve_still_refuses_non_loopback_bind_with_allowlists() {
    assert!(parse_bind("0.0.0.0:8765").is_err());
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
            "0.0.0.0:8765",
            "--allowed-host",
            "wardmem.example.com",
            "--allowed-origin",
            "https://wardmem.example.com",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("non-loopback"), "{stderr}");
}

#[test]
fn default_http_rejects_public_host_even_when_flags_are_absent() {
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
            "--allowed-host",
            "*.example.com",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
}

#[test]
fn reverse_proxy_host_and_origin_are_accepted_only_when_allowlisted() {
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
            vec![Capability::Read],
            None,
        )
        .unwrap();
    drop(store);

    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut child = Command::new(bin())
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
            "--allowed-host",
            "wardmem.example.com",
            "--allowed-origin",
            "https://app.example.com",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(400));

    let url = format!("http://127.0.0.1:{port}/mcp");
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
    let client = reqwest::blocking::Client::new();
    let allowed = client
        .post(&url)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("authorization", "Bearer owner-token")
        .header("host", "wardmem.example.com")
        .header("origin", "https://app.example.com")
        .json(&init)
        .send()
        .unwrap();
    assert_ne!(allowed.status(), 403, "allowlisted host/origin must pass");

    let blocked_host = client
        .post(&url)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("authorization", "Bearer owner-token")
        .header("host", "evil.example")
        .json(&init)
        .send()
        .unwrap();
    assert_eq!(blocked_host.status(), 403);

    let blocked_origin = client
        .post(&url)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("authorization", "Bearer owner-token")
        .header("host", "wardmem.example.com")
        .header("origin", "https://evil.example")
        .json(&init)
        .send()
        .unwrap();
    assert_eq!(blocked_origin.status(), 403);

    let _ = child.kill();
    let _ = child.wait();
}
