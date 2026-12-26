#!/usr/bin/env python3
"""
Stdio <-> Streamable HTTP MCP bridge for wardmem over a loopback SSH tunnel.

Reads tunnel settings from <config-dir>/tunnel.conf (mode 0600) and the agent
bearer token from <config-dir>/<profile>-agent.token (mode 0600). Opens an
ephemeral local port forward (127.0.0.1:<port> -> remote MCP) with a restricted
SSH key and tears it down on stdin EOF, SIGTERM, or SIGINT.

Self-healing:
- ssh stderr is discarded (never an unread PIPE that can fill and hang ssh).
- TunnelManager checks poll() and reaps exited ssh with wait().
- A dead tunnel is restarted on a fresh loopback port with capped exponential backoff.
- ServerAliveInterval=15, ServerAliveCountMax=3, TCPKeepAlive=yes.
- MCP sessions are re-initialized after HTTP 404 or a transport reconnect.
- Read-only / idempotent methods retry once after recovery.
- Mutating tools/call methods are not retried unless --retry-mutations is set;
  the bridge reconnects and returns a structured error so the next call is clean.

Never prints tokens, private keys, or server addresses to stdout or stderr.

Config dir: --config-dir, else WARDMEM_CONFIG_DIR, else $XDG_CONFIG_HOME/wardmem,
else ~/.config/wardmem.
Profile: --profile, else WARDMEM_PROFILE, else "default".

Env overrides (optional, mainly for tests):
  WARDMEM_SSH_BIN             ssh binary to run (default: ssh)
  WARDMEM_SSH_HOST            override ssh_host from tunnel.conf
  WARDMEM_TUNNEL_MAX_ATTEMPTS max tunnel (re)start attempts per recovery (default 4)
  WARDMEM_RETRY_MUTATIONS     set to 1/true/yes to retry mutating tools/call once
"""

from __future__ import annotations

import argparse
import atexit
import http.client
import json
import os
import re
import signal
import socket
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request

BRIDGE_VERSION = "0.6.0"
DEFAULT_PROFILE = "default"
PROFILE_RE = re.compile(r"^[A-Za-z0-9._-]+$")

READ_ONLY_TOOLS = frozenset(
    {
        "memory_search",
        "memory_get",
        "memory_list",
        "memory_status",
        "memory_verify",
        "memory_history",
        "memory_pack",
    }
)

IDEMPOTENT_METHODS = frozenset(
    {
        "initialize",
        "ping",
        "tools/list",
    }
)

# Errors that mean the transport (tunnel or upstream TCP) broke, as opposed to
# an HTTP-level error returned by the server.
TRANSPORT_ERRORS = (
    urllib.error.URLError,
    OSError,
    http.client.HTTPException,
    TimeoutError,
)


def eprint(*args):
    print("[wardmem_bridge]", *args, file=sys.stderr, flush=True)


def default_config_dir() -> str:
    env_dir = os.environ.get("WARDMEM_CONFIG_DIR")
    if env_dir:
        return os.path.expanduser(env_dir)
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        return os.path.join(os.path.expanduser(xdg), "wardmem")
    return os.path.join(os.path.expanduser("~"), ".config", "wardmem")


def env_flag(name: str) -> bool:
    value = os.environ.get(name, "").strip().lower()
    return value in {"1", "true", "yes", "on"}


def check_mode_0600(path: str, label: str):
    if not os.path.isfile(path):
        raise SystemExit(f"Error: {label} not found: {path}")
    st = os.stat(path)
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o077:
        raise SystemExit(
            f"Error: insecure permissions {oct(mode)} on {label} ({path}); expected 0600"
        )


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for_port(port: int, proc: subprocess.Popen, timeout: float = 15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"SSH tunnel exited early with code {proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("Timed out waiting for local SSH tunnel port")


def parse_mcp_response(raw: bytes, content_type: str):
    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        return []
    messages = []
    if (
        "text/event-stream" in (content_type or "").lower()
        or text.startswith("data:")
        or "\ndata:" in text
    ):
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("data:"):
                payload = line[5:].strip()
                if payload:
                    messages.append(json.loads(payload))
    else:
        messages.append(json.loads(text))
    return messages


def tool_name(req_obj) -> str | None:
    if not isinstance(req_obj, dict) or req_obj.get("method") != "tools/call":
        return None
    params = req_obj.get("params")
    if not isinstance(params, dict):
        return None
    name = params.get("name")
    return name if isinstance(name, str) else None


def is_idempotent_request(req_obj) -> bool:
    if not isinstance(req_obj, dict):
        return False
    method = req_obj.get("method")
    if not isinstance(method, str):
        return False
    if method in IDEMPOTENT_METHODS:
        return True
    if method.startswith(("notifications/", "resources/", "prompts/")):
        return True
    if method == "tools/call":
        return tool_name(req_obj) in READ_ONLY_TOOLS
    return False


def mutation_interrupted_error(req_obj, reason: str) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": req_obj.get("id") if isinstance(req_obj, dict) else None,
        "error": {
            "code": -32002,
            "message": (
                "Transport interrupted during a mutating MCP call; "
                "the tunnel was reconnected and the call was not retried "
                "to avoid a duplicate write. Retry the call explicitly."
            ),
            "data": {
                "retryable": False,
                "reconnected": True,
                "reason": reason,
                "method": req_obj.get("method") if isinstance(req_obj, dict) else None,
                "tool": tool_name(req_obj),
            },
        },
    }


class TunnelError(RuntimeError):
    pass


class MutationInterrupted(RuntimeError):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class TunnelManager:
    """Owns the ssh -L child process and restarts it when it dies."""

    def __init__(
        self,
        ssh_key: str,
        ssh_user: str,
        ssh_host: str,
        remote_host: str,
        remote_port: int,
        mcp_path: str,
        ssh_bin: str = "ssh",
        max_attempts: int = 4,
        startup_timeout: float = 15.0,
    ):
        self.ssh_key = ssh_key
        self.ssh_user = ssh_user
        self.ssh_host = ssh_host
        self.remote_host = remote_host
        self.remote_port = remote_port
        self.mcp_path = mcp_path
        self.ssh_bin = ssh_bin
        self.max_attempts = max(1, max_attempts)
        self.startup_timeout = startup_timeout
        self.proc = None
        self.local_port = None
        self.generation = 0
        self.closed = False

    @property
    def endpoint(self) -> str:
        return f"http://127.0.0.1:{self.local_port}{self.mcp_path}"

    def _build_cmd(self, local_port: int):
        return [
            self.ssh_bin,
            "-i",
            self.ssh_key,
            "-N",
            "-T",
            "-o",
            "ExitOnForwardFailure=yes",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=3",
            "-o",
            "TCPKeepAlive=yes",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "ConnectTimeout=15",
            "-L",
            f"127.0.0.1:{local_port}:{self.remote_host}:{self.remote_port}",
            f"{self.ssh_user}@{self.ssh_host}",
        ]

    def _reap(self, proc: subprocess.Popen, timeout: float):
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            pass

    def _stop_proc(self):
        proc = self.proc
        self.proc = None
        self.local_port = None
        if proc is None:
            return
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                self._reap(proc, 2)
        else:
            # Already exited: reap so it does not linger as [ssh] <defunct>.
            self._reap(proc, 1)

    def is_alive(self) -> bool:
        if self.proc is None:
            return False
        if self.proc.poll() is not None:
            return False
        return True

    def _start_once(self):
        local_port = pick_free_port()
        # stderr -> DEVNULL: ssh output is never needed and an unread
        # subprocess.PIPE would block ssh forever once the 64 KiB pipe fills.
        proc = subprocess.Popen(
            self._build_cmd(local_port),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=False,
        )
        self.proc = proc
        self.local_port = local_port
        try:
            wait_for_port(local_port, proc, timeout=self.startup_timeout)
        except Exception:
            self._stop_proc()
            raise

    def start(self):
        """(Re)start the tunnel with bounded exponential backoff."""
        self._stop_proc()
        last_exc = None
        delay = 0.5
        for attempt in range(1, self.max_attempts + 1):
            if self.closed:
                raise TunnelError("tunnel manager is closed")
            try:
                self._start_once()
                self.generation += 1
                return
            except Exception as exc:  # noqa: BLE001 - message never includes host/IP
                last_exc = exc
                eprint(
                    f"Tunnel start attempt {attempt}/{self.max_attempts} failed: {type(exc).__name__}"
                )
                if attempt < self.max_attempts:
                    time.sleep(delay)
                    delay = min(delay * 2, 4.0)
        raise TunnelError(f"unable to establish SSH tunnel: {type(last_exc).__name__}")

    def ensure_tunnel(self) -> bool:
        """Return True if the tunnel was (re)started, False if it was already alive."""
        if self.is_alive():
            return False
        if self.proc is not None:
            eprint(f"SSH tunnel exited (code {self.proc.returncode}); restarting")
        self.start()
        return True

    def force_restart(self):
        self.start()

    def close(self):
        self.closed = True
        self._stop_proc()


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="wardmem MCP stdio <-> HTTP SSH bridge")
    parser.add_argument(
        "--profile",
        default=os.environ.get("WARDMEM_PROFILE") or DEFAULT_PROFILE,
        help="Agent profile (default: WARDMEM_PROFILE or 'default')",
    )
    parser.add_argument(
        "--config-dir",
        default=None,
        help="Directory with tunnel.conf and <profile>-agent.token (mode 0600)",
    )
    parser.add_argument("--config", default=None, help="Explicit path to tunnel.conf (0600)")
    parser.add_argument(
        "--token-file", default=None, help="Explicit path to bearer token file (0600)"
    )
    parser.add_argument("--timeout", type=float, default=30.0, help="HTTP request timeout seconds")
    parser.add_argument(
        "--retry-mutations",
        action="store_true",
        default=env_flag("WARDMEM_RETRY_MUTATIONS"),
        help="Retry mutating tools/call once after tunnel recovery (unsafe if the write already landed)",
    )
    return parser.parse_args(argv)


def resolve_paths(args):
    config_dir = os.path.expanduser(args.config_dir) if args.config_dir else default_config_dir()
    profile = args.profile
    if not PROFILE_RE.match(profile):
        raise SystemExit("Error: profile must match [A-Za-z0-9._-]+")
    config_path = (
        os.path.expanduser(args.config) if args.config else os.path.join(config_dir, "tunnel.conf")
    )
    token_path = (
        os.path.expanduser(args.token_file)
        if args.token_file
        else os.path.join(config_dir, f"{profile}-agent.token")
    )
    return config_dir, profile, config_path, token_path


def main(argv=None):
    args = parse_args(argv)
    _config_dir, _profile, config_path, token_path = resolve_paths(args)

    check_mode_0600(config_path, "tunnel config")
    with open(config_path, "r", encoding="utf-8") as handle:
        cfg = json.load(handle)

    check_mode_0600(token_path, "token file")
    with open(token_path, "r", encoding="utf-8") as handle:
        token = handle.read().strip()
    if not token:
        raise SystemExit("Error: token file is empty")

    ssh_key = os.path.expanduser(cfg["ssh_key"])
    check_mode_0600(ssh_key, "SSH key")
    ssh_host = os.environ.get("WARDMEM_SSH_HOST") or cfg["ssh_host"]
    ssh_user = cfg.get("ssh_user", "wardmem-tunnel")
    remote_host = cfg.get("remote_host", "127.0.0.1")
    remote_port = int(cfg.get("remote_port", 8765))
    mcp_path = cfg.get("mcp_path", "/mcp")
    try:
        max_attempts = int(os.environ.get("WARDMEM_TUNNEL_MAX_ATTEMPTS", "4"))
    except ValueError:
        max_attempts = 4

    tunnel = TunnelManager(
        ssh_key=ssh_key,
        ssh_user=ssh_user,
        ssh_host=ssh_host,
        remote_host=remote_host,
        remote_port=remote_port,
        mcp_path=mcp_path,
        ssh_bin=os.environ.get("WARDMEM_SSH_BIN", "ssh"),
        max_attempts=max_attempts,
    )

    def cleanup():
        tunnel.close()

    atexit.register(cleanup)

    def handle_sig(_signum, _frame):
        cleanup()
        sys.exit(0)

    signal.signal(signal.SIGTERM, handle_sig)
    signal.signal(signal.SIGINT, handle_sig)

    try:
        tunnel.start()
    except Exception as exc:
        cleanup()
        eprint(f"Failed to establish tunnel: {type(exc).__name__}")
        sys.exit(1)

    session_id = None
    last_init_line = None

    def send_http(payload_line: str, sid):
        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Connection": "close",
        }
        if sid:
            headers["Mcp-Session-Id"] = sid
        http_req = urllib.request.Request(
            tunnel.endpoint,
            data=payload_line.encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(http_req, timeout=args.timeout) as resp:
            new_sid = resp.headers.get("Mcp-Session-Id")
            ctype = resp.headers.get("Content-Type", "")
            if "text/event-stream" in ctype.lower():
                chunks = []
                got_data = False
                for raw_ev in resp:
                    chunks.append(raw_ev)
                    stripped = raw_ev.strip()
                    if stripped.startswith(b"data:"):
                        payload = stripped[5:].strip()
                        if payload:
                            got_data = True
                    elif stripped == b"" and got_data:
                        break
                body = b"".join(chunks)
            else:
                body = resp.read()
            return (new_sid.strip() if new_sid else sid), body, ctype

    def reinitialize_session(reason: str):
        nonlocal session_id
        init_payload = last_init_line or json.dumps(
            {
                "jsonrpc": "2.0",
                "id": "bridge-reinit",
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "wardmem_bridge", "version": BRIDGE_VERSION},
                },
            }
        )
        session_id = None
        new_sid, _, _ = send_http(init_payload, None)
        session_id = new_sid
        try:
            send_http(
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                session_id,
            )
        except Exception:
            pass
        eprint(f"Reinitialized MCP session ({reason})")

    def recover_transport(reason: str, force: bool):
        """Bring the tunnel back and re-create the MCP session. Bounded, no loops."""
        if force:
            tunnel.force_restart()
        else:
            tunnel.ensure_tunnel()
        reinitialize_session(reason)

    def may_retry(req_obj) -> bool:
        return args.retry_mutations or is_idempotent_request(req_obj)

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req_obj = json.loads(line)
        except json.JSONDecodeError as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            sys.stdout.write(json.dumps(err, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            continue

        is_initialize = isinstance(req_obj, dict) and req_obj.get("method") == "initialize"
        if is_initialize:
            last_init_line = line

        is_notification = (
            isinstance(req_obj, dict)
            and ("id" not in req_obj or req_obj.get("id") is None)
            and ("method" in req_obj)
        )

        body = b""
        ctype = ""
        try:
            restarted = False
            try:
                restarted = tunnel.ensure_tunnel()
            except TunnelError as exc:
                raise OSError(str(exc)) from exc
            if restarted and not is_initialize:
                try:
                    reinitialize_session("tunnel restarted")
                except TRANSPORT_ERRORS:
                    pass

            retried = False
            while True:
                try:
                    session_id, body, ctype = send_http(
                        line, None if is_initialize else session_id
                    )
                    break
                except urllib.error.HTTPError as exc:
                    if exc.code == 404 and not is_initialize and not retried:
                        try:
                            exc.read()
                        except Exception:
                            pass
                        retried = True
                        reinitialize_session("HTTP 404")
                        if may_retry(req_obj):
                            continue
                        raise MutationInterrupted("HTTP 404") from exc
                    raise
                except TRANSPORT_ERRORS as exc:
                    if retried:
                        raise
                    retried = True
                    eprint(f"Transport error: {type(exc).__name__}; recovering tunnel")
                    recover_transport(type(exc).__name__, force=tunnel.is_alive())
                    if is_initialize or may_retry(req_obj):
                        continue
                    raise MutationInterrupted(type(exc).__name__) from exc
            if not is_notification:
                for msg in parse_mcp_response(body, ctype):
                    sys.stdout.write(json.dumps(msg, ensure_ascii=False) + "\n")
                    sys.stdout.flush()
        except MutationInterrupted as exc:
            eprint(f"Mutating call interrupted ({exc.reason}); not retrying")
            if not is_notification:
                sys.stdout.write(
                    json.dumps(mutation_interrupted_error(req_obj, exc.reason), ensure_ascii=False)
                    + "\n"
                )
                sys.stdout.flush()
        except urllib.error.HTTPError as exc:
            try:
                err_body = exc.read().decode("utf-8", errors="replace")[:300]
            except Exception:
                err_body = ""
            eprint(f"HTTP error {exc.code}")
            if not is_notification:
                err = {
                    "jsonrpc": "2.0",
                    "id": req_obj.get("id") if isinstance(req_obj, dict) else None,
                    "error": {"code": -32000, "message": f"HTTP {exc.code}: {err_body}"},
                }
                sys.stdout.write(json.dumps(err, ensure_ascii=False) + "\n")
                sys.stdout.flush()
        except Exception as exc:
            eprint(f"Transport error: {type(exc).__name__}")
            if not is_notification:
                err = {
                    "jsonrpc": "2.0",
                    "id": req_obj.get("id") if isinstance(req_obj, dict) else None,
                    "error": {
                        "code": -32001,
                        "message": f"Bridge transport error: {type(exc).__name__}",
                    },
                }
                sys.stdout.write(json.dumps(err, ensure_ascii=False) + "\n")
                sys.stdout.flush()

    cleanup()


if __name__ == "__main__":
    main()
