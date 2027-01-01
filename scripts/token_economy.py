#!/usr/bin/env python3
"""Measure startup tokens before vs after delta/core loading.

Tokenizer: ceil(chars / 4), the same approximation used by memory_pack.
Synthetic data only.
"""

from __future__ import annotations

import json
import math
import os
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
BIN = Path(os.environ.get("WARDMEM_BIN", ROOT / "target" / "debug" / "wardmem"))


def tokens(text: str) -> int:
    return max(1, math.ceil(len(text) / 4))


class Client:
    def __init__(self, vault: Path, data: Path) -> None:
        self.proc = subprocess.Popen(
            [
                str(BIN),
                "serve",
                "--owner",
                "--vault",
                str(vault),
                "--data-dir",
                str(data),
                "--transport",
                "stdio",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.next_id = 1
        self.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "token-economy", "version": "0"},
            },
        )
        self.notify("notifications/initialized", {})

    def notify(self, method: str, params: dict) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": method, "params": params}) + "\n")
        self.proc.stdin.flush()

    def request(self, method: str, params: dict) -> dict:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        msg_id = self.next_id
        self.next_id += 1
        self.proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "id": msg_id, "method": method, "params": params}) + "\n"
        )
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError("wardmem stdio closed")
            payload = json.loads(line)
            if payload.get("id") == msg_id:
                return payload

    def call(self, name: str, arguments: dict) -> tuple[dict, str]:
        response = self.request("tools/call", {"name": name, "arguments": arguments})
        text = response["result"]["content"][0]["text"]
        return json.loads(text), text

    def close(self) -> None:
        self.proc.kill()
        self.proc.wait()


def write_rule(client: Client, namespace: str, title: str, body: str, hard: bool) -> None:
    args = {
        "namespace": namespace,
        "title": title,
        "body": body,
        "origin_kind": "owner",
        "tags": ["hard", "priority:100"] if hard else ["priority:1"],
        "summary": body.splitlines()[0][:120],
    }
    client.call("memory_write", args)


def fill_namespace(client: Client, namespace: str, count: int, total_chars: int, long_note: int | None, hard: int) -> None:
    remaining = total_chars
    for i in range(count):
        left = count - i
        size = remaining // left
        if long_note is not None and i == 0:
            size = long_note
        size = max(32, size)
        remaining -= size
        body = (f"{namespace}-rule-{i} " + ("x" * size))[:size]
        write_rule(client, namespace, f"{namespace}-{i}", body, i < hard)


def measure(client: Client, namespace: str, query: str) -> dict:
    full, full_text = client.call("active_rules_digest", {"namespace": namespace, "limit": 200})
    core, core_text = client.call("active_rules_digest", {"namespace": namespace, "mode": "core", "limit": 200})
    pack, pack_text = client.call(
        "memory_pack",
        {"query": query, "namespace": namespace, "budget_tokens": 400},
    )
    warm, warm_text = client.call(
        "active_rules_digest",
        {"namespace": namespace, "if_version": full["rules_version"], "limit": 200},
    )
    write_rule(client, namespace, f"{namespace}-delta", "one changed rule body for delta", False)
    delta, delta_text = client.call(
        "active_rules_digest",
        {"namespace": namespace, "since_version": full["rules_version"], "limit": 200},
    )
    cold = core_text + pack_text
    return {
        "namespace": namespace,
        "rules": full.get("count"),
        "before_chars": len(full_text),
        "before_tokens": tokens(full_text),
        "core_tokens": tokens(core_text),
        "pack_tokens": tokens(pack_text),
        "cold_after_tokens": tokens(cold),
        "warm_not_modified_tokens": tokens(warm_text),
        "warm_delta_tokens": tokens(delta_text),
        "hard_rule_count": core.get("hard_rule_count"),
        "not_modified": warm.get("not_modified"),
        "delta_added": len(delta.get("added") or []),
        "pack_facts": len(pack.get("facts") or []),
    }


def main() -> int:
    if not BIN.exists():
        print(f"missing binary {BIN}; run cargo build --locked", file=sys.stderr)
        return 1
    with tempfile.TemporaryDirectory() as tmp:
        vault = Path(tmp) / "vault"
        data = Path(tmp) / "data"
        vault.mkdir()
        data.mkdir()
        client = Client(vault, data)
        try:
            fill_namespace(client, "alpha", 53, 67_000, None, 10)
            fill_namespace(client, "beta", 39, 159_000, 18_000, 10)
            reports = [
                measure(client, "alpha", "alpha-rule-3"),
                measure(client, "beta", "beta-rule-3"),
            ]
        finally:
            client.close()
    print(json.dumps({"tokenizer": "ceil(chars/4)", "reports": reports}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
