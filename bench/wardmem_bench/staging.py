import json
import os
from pathlib import Path
import secrets
import socket
import subprocess as sp
import tempfile
import time

from .mcp_client import HttpClient, StdioClient


class Stage:
    def __init__(self, options, transport="http", namespaces=("bench",), agents=1):
        self.opts = options
        self.transport = transport
        self.namespaces = list(namespaces)
        self.agents = agents
        self.process = None
        self.keys = {}

    def __enter__(self):
        root = Path(tempfile.gettempdir()).resolve()
        if root.is_relative_to("/var/lib/wardmem"):
            raise ValueError("unsafe temporary directory")
        self.tmp = tempfile.TemporaryDirectory(prefix="wardmem-bench-", dir=root)
        try:
            vault, data = [Path(self.tmp.name, part).resolve() for part in ("vault", "data")]
            for path in (vault, data):
                if path.is_relative_to("/var/lib/wardmem"):
                    raise ValueError("unsafe staging path")
                path.mkdir()
            self.paths = ["--vault", vault, "--data-dir", data]
            (data / "wardmem.json").write_text('{"rate_limit_per_minute":0}')
            self.binary = str(Path(self.opts.binary).resolve())
            self.var = self.opts.token_env
            for role in ["owner"] + [f"agent{i}" for i in range(self.agents)]:
                key = secrets.token_hex(32)
                self.keys[role] = key
                cmd = [self.binary, "token", "add", "--data-dir", data, "--client-id", role,
                       "--token-env", self.var]
                for ns in (["*"] if role == "owner" else self.namespaces):
                    cmd.extend(["--namespace", ns])
                caps = ["read", "propose"]
                if role == "owner":
                    caps.extend(["write_verified", "promote"])
                for cap in caps:
                    cmd.extend(["--capability", cap])
                sp.run(cmd, check=True, env={**os.environ, self.var: key}, stdout=sp.DEVNULL)
            extra = self.opts.serve_arg
            if any(x.split("=")[0] in ("--vault", "--data-dir", "--transport", "--bind",
                                        "--token-env", "--noise-bind") for x in extra):
                raise ValueError("reserved staging argument")
            self.cmd = [self.binary, "serve", *self.paths, "--transport", self.transport, *extra]
            if self.transport == "http":
                self.start_http()
            return self
        except BaseException:
            self.__exit__()
            raise

    def start_http(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", self.opts.port))
            port = sock.getsockname()[1]
            if port == 8765:
                raise ValueError("reserved port")
        addr = f"127.0.0.1:{port}"
        self.url = "http://" + addr
        self.process = sp.Popen([*self.cmd, "--bind", addr], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        opener = HttpClient(self.url, "").opener
        for _ in range(200):
            if self.process.poll() is not None:
                raise RuntimeError("HTTP server exited during startup")
            try:
                with opener.open(self.url + "/health", timeout=1):
                    return
            except OSError:
                time.sleep(.05)
        raise TimeoutError("health check")

    def client(self, role="owner", index=0):
        key = self.keys[role if role == "owner" else f"agent{index}"]
        if self.transport == "http":
            client = HttpClient(self.url, key)
        else:
            self.stop()
            client = StdioClient([*self.cmd, "--token-env", self.var], {**os.environ, self.var: key})
            self.process = client.process
        client.initialize()
        return client

    def stop(self):
        p = self.process
        if p is None:
            return
        if p.stdin:
            try:
                p.stdin.close()
            except BrokenPipeError:
                pass
        else:
            p.terminate()
        try:
            p.wait(timeout=5)
        except sp.TimeoutExpired:
            p.kill()
            p.wait()
        if p.stdout:
            p.stdout.close()
        self.process = None

    def verify(self):
        self.stop()
        proc = sp.run([self.binary, "verify", *self.paths, "--json"], capture_output=True)
        try:
            report = json.loads(proc.stdout)["result"]
        except (KeyError, ValueError):
            report = {}
        return dict(exit_code=proc.returncode, ok=proc.returncode == 0 and report.get("ok", False),
                    entries=report.get("entries"))

    def __exit__(self, *args):
        try:
            self.stop()
        finally:
            self.tmp.cleanup()
