use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};

pub struct StdioClient {
    child: Child,
    stdin: std::process::ChildStdin,
    stdout: BufReader<std::process::ChildStdout>,
    next_id: u64,
}

impl StdioClient {
    pub fn spawn(
        vault: &std::path::Path,
        data: &std::path::Path,
        export_root: &std::path::Path,
        args: &[&str],
        vars: &[(&str, &str)],
    ) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_wardmem"))
            .env_remove("WARDMEM_STDIO_ROLE")
            .env_remove("WARDMEM_STDIO_NAMESPACES")
            .envs(vars.iter().copied())
            .args(["serve"])
            .args(args)
            .args([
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
        let response = self.request(
            "initialize",
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "wardmem-test", "version": "0"}
            }),
        );
        assert!(response["result"]["serverInfo"].is_object(), "{response}");
        self.notify("notifications/initialized", json!({}));
    }

    fn notify(&mut self, method: &str, params: Value) {
        let msg = json!({"jsonrpc":"2.0","method": method, "params": params});
        writeln!(self.stdin, "{msg}").unwrap();
        self.stdin.flush().unwrap();
    }

    pub fn request(&mut self, method: &str, params: Value) -> Value {
        let (value, _) = self.request_line(method, params);
        value
    }

    pub fn request_line(&mut self, method: &str, params: Value) -> (Value, String) {
        let id = self.next_id;
        self.next_id += 1;
        self.request_line_with_id(json!(id), method, params)
    }

    #[allow(dead_code)]
    pub fn request_line_with_id(
        &mut self,
        id: Value,
        method: &str,
        params: Value,
    ) -> (Value, String) {
        let msg = json!({"jsonrpc":"2.0","id": id, "method": method, "params": params});
        writeln!(self.stdin, "{msg}").unwrap();
        self.stdin.flush().unwrap();
        loop {
            let mut line = String::new();
            self.stdout.read_line(&mut line).expect("read mcp line");
            assert!(!line.is_empty(), "unexpected EOF");
            let value: Value = serde_json::from_str(&line).expect("json rpc");
            assert_eq!(value["jsonrpc"], "2.0");
            if value.get("id") == Some(&id) {
                return (value, line);
            }
        }
    }

    #[allow(dead_code)]
    pub fn stderr(&mut self) -> String {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
        let mut errors = String::new();
        self.child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut errors)
            .unwrap();
        errors
    }

    pub fn call(&mut self, name: &str, arguments: Value) -> Value {
        let response = self.request("tools/call", json!({"name": name, "arguments": arguments}));
        let text = response["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string();
        serde_json::from_str(&text).unwrap_or(json!({"raw": text, "response": response}))
    }

    #[allow(dead_code)]
    pub fn call_text(&mut self, name: &str, arguments: Value) -> String {
        self.call_wire(name, arguments).0
    }

    #[allow(dead_code)]
    pub fn call_wire(&mut self, name: &str, arguments: Value) -> (String, String) {
        let id = self.next_id;
        self.next_id += 1;
        self.call_wire_with_id(json!(id), name, arguments)
    }

    #[allow(dead_code)]
    pub fn call_wire_with_id(
        &mut self,
        id: Value,
        name: &str,
        arguments: Value,
    ) -> (String, String) {
        let (response, line) = self.request_line_with_id(
            id,
            "tools/call",
            json!({"name": name, "arguments": arguments}),
        );
        let text = response["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string();
        (text, line)
    }

    #[allow(dead_code)]
    pub fn list_tools(&mut self) -> Value {
        self.request("tools/list", json!({}))
    }
}

impl Drop for StdioClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
