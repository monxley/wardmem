#!/usr/bin/env python3
"""Regression tests for contrib/wardmem_bridge.py.

Uses a local mock /mcp server and a fake ssh forwarder. No real SSH, tokens,
or remote hosts are required.
"""

from __future__ import annotations

import json
import os
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BRIDGE = Path(__file__).resolve().parent / "wardmem_bridge.py"
PLACEHOLDER_TOKEN = "test-token-placeholder"
PLACEHOLDER_HOST = "memory-host.example.com"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def write_0600(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    os.chmod(path, 0o600)


def proc_children(pid: int) -> list[int]:
    children: list[int] = []
    try:
        task_dir = Path(f"/proc/{pid}/task")
        for task in task_dir.iterdir():
            child_file = task / "children"
            if child_file.exists():
                text = child_file.read_text(encoding="utf-8").strip()
                if text:
                    children.extend(int(part) for part in text.split())
    except OSError:
        pass
    if children:
        return children
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat_text = (entry / "stat").read_text(encoding="utf-8")
        except OSError:
            continue
        rparen = stat_text.rfind(")")
        fields = stat_text[rparen + 2 :].split()
        if len(fields) >= 2 and int(fields[1]) == pid:
            children.append(int(entry.name))
    return children


def proc_state(pid: int) -> str | None:
    try:
        stat_text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except OSError:
        return None
    rparen = stat_text.rfind(")")
    fields = stat_text[rparen + 2 :].split()
    return fields[0] if fields else None


def zombie_children(pid: int) -> list[int]:
    zombies = []
    for child in proc_children(pid):
        if proc_state(child) == "Z":
            zombies.append(child)
        zombies.extend(zombie_children(child))
    return zombies


FAKE_SSH = r'''#!/usr/bin/env python3
import os
import socket
import sys
import threading

def parse_forward(argv):
    local_port = None
    remote_host = "127.0.0.1"
    remote_port = None
    i = 0
    while i < len(argv):
        if argv[i] == "-L" and i + 1 < len(argv):
            spec = argv[i + 1]
            parts = spec.split(":")
            if len(parts) == 4:
                local_port = int(parts[1])
                remote_host = parts[2]
                remote_port = int(parts[3])
            elif len(parts) == 3:
                local_port = int(parts[0])
                remote_host = parts[1]
                remote_port = int(parts[2])
            i += 2
            continue
        i += 1
    if local_port is None or remote_port is None:
        sys.stderr.write("fake ssh: missing -L forward\n")
        sys.exit(2)
    return local_port, remote_host, remote_port

def pipe(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

def handle(client, remote_host, remote_port):
    upstream = None
    try:
        upstream = socket.create_connection((remote_host, remote_port), timeout=5)
        t1 = threading.Thread(target=pipe, args=(client, upstream), daemon=True)
        t2 = threading.Thread(target=pipe, args=(upstream, client), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
    except OSError:
        pass
    finally:
        try:
            client.close()
        except OSError:
            pass
        if upstream is not None:
            try:
                upstream.close()
            except OSError:
                pass

def main():
    flood = int(os.environ.get("FAKE_SSH_STDERR_BYTES", "0") or "0")
    if flood > 0:
        sys.stderr.write("E" * flood)
        sys.stderr.flush()
    local_port, remote_host, remote_port = parse_forward(sys.argv[1:])
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", local_port))
    server.listen(16)
    server.settimeout(0.5)
    pid_file = os.environ.get("FAKE_SSH_PID_FILE")
    if pid_file:
        with open(pid_file, "a", encoding="utf-8") as pid_handle:
            pid_handle.write(f"{os.getpid()}\n")
    while True:
        try:
            client, _addr = server.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        threading.Thread(
            target=handle, args=(client, remote_host, remote_port), daemon=True
        ).start()

if __name__ == "__main__":
    main()
'''


class MockMcpState:
    def __init__(self):
        self.lock = threading.Lock()
        self.sessions: dict[str, bool] = {}
        self.next_session = 1
        self.write_count = 0
        self.drop_after_write = False
        self.drop_sessions_before_next = False
        self.requests: list[dict] = []

    def reset_sessions(self):
        with self.lock:
            self.sessions.clear()


class MockMcpHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, _format, *_args):
        return

    def do_POST(self):
        if self.path != "/mcp":
            self.send_error(404, "not found")
            return
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            self.send_error(400, "bad json")
            return

        state: MockMcpState = self.server.state  # type: ignore[attr-defined]
        method = payload.get("method")
        session = self.headers.get("Mcp-Session-Id")
        with state.lock:
            state.requests.append(payload)
            if state.drop_sessions_before_next:
                state.sessions.clear()
                state.drop_sessions_before_next = False

        if method == "initialize":
            with state.lock:
                sid = f"sess-{state.next_session}"
                state.next_session += 1
                state.sessions[sid] = True
            result = {
                "jsonrpc": "2.0",
                "id": payload.get("id"),
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "mock-wardmem", "version": "0"},
                },
            }
            self._send_json(result, session_id=sid)
            return

        with state.lock:
            known = bool(session) and session in state.sessions
        if not known:
            body = b"Not Found: Session not found"
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            return

        if method == "notifications/initialized":
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            return

        if method == "tools/list":
            result = {
                "jsonrpc": "2.0",
                "id": payload.get("id"),
                "result": {"tools": [{"name": "memory_search"}, {"name": "memory_write"}]},
            }
            self._send_json(result, session_id=session)
            return

        if method == "tools/call":
            name = (payload.get("params") or {}).get("name")
            if name == "memory_write":
                with state.lock:
                    state.write_count += 1
                    drop = state.drop_after_write
                    count = state.write_count
                if drop:
                    self.close_connection = True
                    try:
                        self.connection.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    self.connection.close()
                    return
                result = {
                    "jsonrpc": "2.0",
                    "id": payload.get("id"),
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps({"ok": True, "writes": count}),
                            }
                        ]
                    },
                }
                self._send_json(result, session_id=session)
                return
            result = {
                "jsonrpc": "2.0",
                "id": payload.get("id"),
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps({"hits": [], "tool": name}),
                        }
                    ]
                },
            }
            self._send_json(result, session_id=session)
            return

        if method == "ping":
            self._send_json(
                {"jsonrpc": "2.0", "id": payload.get("id"), "result": {}},
                session_id=session,
            )
            return

        self._send_json(
            {
                "jsonrpc": "2.0",
                "id": payload.get("id"),
                "error": {"code": -32601, "message": f"unknown method {method}"},
            },
            session_id=session,
        )

    def _send_json(self, payload: dict, session_id: str | None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if session_id:
            self.send_header("Mcp-Session-Id", session_id)
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


class MockMcpServer:
    def __init__(self):
        self.state = MockMcpState()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), MockMcpHandler)
        self.httpd.state = self.state  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def port(self) -> int:
        return self.httpd.server_address[1]

    def start(self):
        self.thread.start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)


class BridgeHarness:
    def __init__(self, tmp: Path, mock: MockMcpServer, extra_env: dict | None = None):
        self.tmp = tmp
        self.mock = mock
        self.config_dir = tmp / "config"
        self.config_dir.mkdir()
        self.ssh_key = self.config_dir / "tunnel_ed25519"
        write_0600(self.ssh_key, "placeholder-ssh-key\n")
        write_0600(self.config_dir / "default-agent.token", PLACEHOLDER_TOKEN + "\n")
        tunnel = {
            "ssh_key": str(self.ssh_key),
            "ssh_user": "wardmem-tunnel",
            "ssh_host": PLACEHOLDER_HOST,
            "remote_host": "127.0.0.1",
            "remote_port": mock.port,
            "mcp_path": "/mcp",
        }
        write_0600(self.config_dir / "tunnel.conf", json.dumps(tunnel) + "\n")
        self.fake_ssh = tmp / "fake_ssh.py"
        self.fake_ssh.write_text(FAKE_SSH, encoding="utf-8")
        os.chmod(self.fake_ssh, 0o755)
        self.pid_file = tmp / "ssh.pids"
        self.pid_file.write_text("", encoding="utf-8")
        env = os.environ.copy()
        env["WARDMEM_SSH_BIN"] = str(self.fake_ssh)
        env["WARDMEM_CONFIG_DIR"] = str(self.config_dir)
        env["WARDMEM_PROFILE"] = "default"
        env["WARDMEM_TUNNEL_MAX_ATTEMPTS"] = "4"
        env["FAKE_SSH_PID_FILE"] = str(self.pid_file)
        if extra_env:
            env.update(extra_env)
        self.env = env
        self.proc = subprocess.Popen(
            [sys.executable, str(BRIDGE), "--config-dir", str(self.config_dir), "--profile", "default"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            text=True,
            bufsize=1,
        )
        self.next_id = 1

    def ssh_pids(self) -> list[int]:
        text = self.pid_file.read_text(encoding="utf-8").strip()
        if not text:
            return []
        return [int(line) for line in text.splitlines() if line.strip()]

    def live_ssh_pids(self) -> list[int]:
        live = []
        for pid in self.ssh_pids():
            state = proc_state(pid)
            if state is not None and state != "Z":
                live.append(pid)
        return live

    def request(self, method: str, params=None, timeout: float = 10.0) -> dict:
        req_id = self.next_id
        self.next_id += 1
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()
        return self._read_response(req_id, timeout)

    def notify(self, method: str, params=None) -> None:
        payload = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()

    def _read_response(self, req_id: int, timeout: float) -> dict:
        assert self.proc.stdout is not None
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                stderr = self.proc.stderr.read() if self.proc.stderr else ""
                raise AssertionError(f"bridge exited early: {stderr}")
            line = self.proc.stdout.readline()
            if not line:
                time.sleep(0.05)
                continue
            msg = json.loads(line)
            if msg.get("id") == req_id:
                return msg
        raise TimeoutError(f"timed out waiting for response id={req_id}")

    def initialize(self) -> dict:
        result = self.request(
            "initialize",
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "bridge-test", "version": "0"},
            },
        )
        self.notify("notifications/initialized", {})
        return result

    def close(self):
        if self.proc.poll() is None:
            if self.proc.stdin:
                try:
                    self.proc.stdin.close()
                except OSError:
                    pass
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.send_signal(signal.SIGTERM)
                try:
                    self.proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=2)
        for stream in (self.proc.stdout, self.proc.stderr):
            if stream:
                try:
                    stream.close()
                except OSError:
                    pass


class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.mock = MockMcpServer()
        self.mock.start()
        self.harness = None

    def tearDown(self):
        if self.harness is not None:
            self.harness.close()
        self.mock.stop()
        self.tmp.cleanup()

    def start_bridge(self, extra_env=None) -> BridgeHarness:
        self.harness = BridgeHarness(Path(self.tmp.name), self.mock, extra_env=extra_env)
        init = self.harness.initialize()
        self.assertIn("result", init)
        return self.harness

    def test_stderr_flood_does_not_hang(self):
        harness = self.start_bridge(extra_env={"FAKE_SSH_STDERR_BYTES": str(200 * 1024)})
        listed = harness.request("tools/list", {})
        self.assertIn("result", listed)
        ping = harness.request("ping", {})
        self.assertIn("result", ping)

    def test_kill_ssh_recovers_without_zombies(self):
        harness = self.start_bridge()
        search = harness.request(
            "tools/call",
            {"name": "memory_search", "arguments": {"query": "notes"}},
        )
        self.assertIn("result", search)
        live = harness.live_ssh_pids()
        self.assertTrue(live, "expected a live fake ssh child")
        os.kill(live[-1], signal.SIGKILL)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and proc_state(live[-1]) not in (None, "Z"):
            time.sleep(0.05)
        recovered = harness.request(
            "tools/call",
            {"name": "memory_search", "arguments": {"query": "notes"}},
        )
        self.assertIn("result", recovered, recovered)
        time.sleep(0.2)
        self.assertEqual(zombie_children(harness.proc.pid), [])
        self.assertTrue(harness.live_ssh_pids(), "tunnel should have restarted")

    def test_session_loss_404_recovers_read(self):
        harness = self.start_bridge()
        self.mock.state.drop_sessions_before_next = True
        recovered = harness.request(
            "tools/call",
            {"name": "memory_get", "arguments": {"id": "01JEXAMPLE0000000000000000"}},
        )
        self.assertIn("result", recovered, recovered)
        self.assertGreaterEqual(self.mock.state.next_session, 3)

    def test_mutating_call_is_not_retried_after_drop(self):
        harness = self.start_bridge()
        self.mock.state.drop_after_write = True
        response = harness.request(
            "tools/call",
            {
                "name": "memory_write",
                "arguments": {
                    "namespace": "notes",
                    "title": "Once",
                    "body": "write once",
                    "origin_kind": "owner",
                },
            },
        )
        self.assertIn("error", response, response)
        self.assertEqual(response["error"]["code"], -32002)
        self.assertFalse(response["error"]["data"]["retryable"])
        self.assertEqual(self.mock.state.write_count, 1)
        self.mock.state.drop_after_write = False
        follow = harness.request(
            "tools/call",
            {"name": "memory_search", "arguments": {"query": "notes"}},
        )
        self.assertIn("result", follow, follow)
        self.assertEqual(self.mock.state.write_count, 1)

    def test_stdin_eof_stops_ssh(self):
        harness = self.start_bridge()
        live = harness.live_ssh_pids()
        self.assertTrue(live)
        harness.close()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and any(proc_state(pid) not in (None,) for pid in live):
            time.sleep(0.05)
        for pid in live:
            self.assertIsNone(proc_state(pid), f"ssh pid {pid} still present")
        self.harness = None

    def test_rejects_world_readable_token(self):
        tmp = Path(self.tmp.name)
        config_dir = tmp / "insecure"
        config_dir.mkdir()
        key = config_dir / "tunnel_ed25519"
        write_0600(key, "placeholder-ssh-key\n")
        token = config_dir / "default-agent.token"
        token.write_text(PLACEHOLDER_TOKEN + "\n", encoding="utf-8")
        os.chmod(token, 0o644)
        tunnel = {
            "ssh_key": str(key),
            "ssh_host": PLACEHOLDER_HOST,
            "remote_port": self.mock.port,
        }
        write_0600(config_dir / "tunnel.conf", json.dumps(tunnel) + "\n")
        proc = subprocess.run(
            [sys.executable, str(BRIDGE), "--config-dir", str(config_dir)],
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("insecure permissions", proc.stderr)
        self.assertNotIn(PLACEHOLDER_TOKEN, proc.stdout)
        self.assertNotIn(PLACEHOLDER_TOKEN, proc.stderr)


if __name__ == "__main__":
    mode = stat.S_IMODE(BRIDGE.stat().st_mode)
    if not (mode & 0o111):
        os.chmod(BRIDGE, mode | 0o111)
    unittest.main()
