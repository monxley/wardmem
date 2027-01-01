#!/usr/bin/env bash
# Clean-install smoke test for wardmem v0.7.0.
#
# Usage:
#   scripts/release-smoke-0.7.0.sh
#   scripts/release-smoke-0.7.0.sh --path .
#   scripts/release-smoke-0.7.0.sh --rev <git-sha>
#   scripts/release-smoke-0.7.0.sh --bin /path/to/wardmem
#
# Environment:
#   WARDMEM_SMOKE_KEEP=1   keep the temporary HOME / install root
#   WARDMEM_SMOKE_SKIP_INSTALL=1  reuse --bin or an already installed binary
#   WARDMEM_SMOKE_SKIP_PACKAGE=1  skip cargo package / publish --dry-run
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="path"
REV=""
SRC_PATH="$ROOT"
BIN_OVERRIDE=""
GIT_URL="https://github.com/monxley/wardmem"

usage() {
  sed -n '2,16p' "$0" | sed 's/^# \?//'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --path)
      MODE="path"
      SRC_PATH="$(cd "${2:?--path requires a directory}" && pwd)"
      shift 2
      ;;
    --rev)
      MODE="git"
      REV="${2:?--rev requires a git SHA or ref}"
      shift 2
      ;;
    --bin)
      MODE="bin"
      BIN_OVERRIDE="$(cd "$(dirname "${2:?--bin requires a binary}")" && pwd)/$(basename "$2")"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "missing required command: $1" >&2
    exit 1
  }
}

need cargo
need python3
need tar
need rustup

# Honour the crate MSRV even when the host default toolchain is older.
CARGO=(cargo)
if rustup toolchain list | grep -q '^1.89.0'; then
  CARGO=(cargo +1.89.0)
fi

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/wardmem-smoke-0.7.0.XXXXXX")"
SMOKE_HOME="$WORKDIR/home"
INSTALL_ROOT="$WORKDIR/root"
VAULT="$WORKDIR/vault"
DATA="$WORKDIR/data"
CARGO_HOME_SMOKE="$WORKDIR/cargo-home"
LOG="$WORKDIR/smoke.log"
PASS=0
FAIL=0

cleanup() {
  if [[ "${WARDMEM_SMOKE_KEEP:-}" == "1" ]]; then
    echo "kept smoke workdir: $WORKDIR"
  else
    rm -rf "$WORKDIR"
  fi
}
trap cleanup EXIT

mkdir -p "$SMOKE_HOME" "$INSTALL_ROOT" "$VAULT" "$DATA" "$CARGO_HOME_SMOKE"

# Isolate HOME and the install prefix. Keep the host Rust toolchain and crates.
ORIG_CARGO_HOME="${CARGO_HOME:-}"
ORIG_RUSTUP_HOME="${RUSTUP_HOME:-}"
export HOME="$SMOKE_HOME"
if [[ -n "$ORIG_CARGO_HOME" ]]; then
  export CARGO_HOME="$ORIG_CARGO_HOME"
elif [[ -d /usr/local/cargo ]]; then
  export CARGO_HOME="/usr/local/cargo"
else
  export CARGO_HOME="$CARGO_HOME_SMOKE"
fi
if [[ -n "$ORIG_RUSTUP_HOME" ]]; then
  export RUSTUP_HOME="$ORIG_RUSTUP_HOME"
elif [[ -d /usr/local/rustup ]]; then
  export RUSTUP_HOME="/usr/local/rustup"
fi
export PATH="$INSTALL_ROOT/bin:${PATH}"
unset WARDMEM_STDIO_ROLE WARDMEM_STDIO_NAMESPACES WARDMEM_TOKEN || true

log() { printf '%s\n' "$*" | tee -a "$LOG"; }
fail() { log "FAIL: $*"; FAIL=$((FAIL + 1)); }
pass() { log "PASS: $*"; PASS=$((PASS + 1)); }

assert_contains() {
  local haystack="$1" needle="$2" label="$3"
  if [[ "$haystack" == *"$needle"* ]]; then
    pass "$label"
  else
    fail "$label (expected to contain: $needle)"
    log "  got: $haystack"
  fi
}

assert_not_contains() {
  local haystack="$1" needle="$2" label="$3"
  if [[ "$haystack" != *"$needle"* ]]; then
    pass "$label"
  else
    fail "$label (did not expect: $needle)"
    log "  got: $haystack"
  fi
}

log "== wardmem v0.7.0 clean-install smoke =="
log "workdir=$WORKDIR"
log "HOME=$HOME"
log "install_root=$INSTALL_ROOT"

if [[ -e "$HOME/.cargo/bin/wardmem" ]]; then
  fail "fresh HOME already contains \$HOME/.cargo/bin/wardmem"
else
  pass "fresh HOME has no prior wardmem binary"
fi

BIN=""
if [[ "${WARDMEM_SMOKE_SKIP_INSTALL:-}" == "1" && -n "$BIN_OVERRIDE" ]]; then
  BIN="$BIN_OVERRIDE"
elif [[ "$MODE" == "bin" ]]; then
  BIN="$BIN_OVERRIDE"
elif [[ "$MODE" == "git" ]]; then
  log "install: cargo install --git $GIT_URL --rev $REV --locked --root $INSTALL_ROOT"
  "${CARGO[@]}" install --git "$GIT_URL" --rev "$REV" --locked --root "$INSTALL_ROOT"
  BIN="$INSTALL_ROOT/bin/wardmem"
else
  log "install: cargo install --path $SRC_PATH --locked --root $INSTALL_ROOT"
  "${CARGO[@]}" install --path "$SRC_PATH" --locked --root "$INSTALL_ROOT"
  BIN="$INSTALL_ROOT/bin/wardmem"
fi

if [[ ! -x "$BIN" ]]; then
  echo "wardmem binary missing: $BIN" >&2
  exit 1
fi

VERSION="$("$BIN" --version)"
log "version: $VERSION"
assert_contains "$VERSION" "wardmem 0.7.0" "installed binary reports 0.7.0"

mcp_session() {
  # Args: extra serve flags...
  # Reads a JSON list of tool calls from stdin? No: python helper uses env.
  python3 - "$BIN" "$VAULT" "$DATA" "$@" <<'PY'
import json, os, subprocess, sys

bin_path, vault, data = sys.argv[1], sys.argv[2], sys.argv[3]
extra = sys.argv[4:]
cmd = [bin_path, "serve", "--vault", vault, "--data-dir", data, "--transport", "stdio", *extra]
env = os.environ.copy()
env.pop("WARDMEM_STDIO_ROLE", None)
env.pop("WARDMEM_STDIO_NAMESPACES", None)
proc = subprocess.Popen(
    cmd,
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
    env=env,
)

def send(msg):
    proc.stdin.write(json.dumps(msg) + "\n")
    proc.stdin.flush()

def recv_id(want):
    while True:
        line = proc.stdout.readline()
        if not line:
            err = proc.stderr.read()
            raise SystemExit(f"EOF from server; stderr={err!r}")
        msg = json.loads(line)
        if msg.get("id") == want:
            return msg

send({
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2024-11-05",
        "capabilities": {},
        "clientInfo": {"name": "wardmem-release-smoke", "version": "0.7.0"},
    },
})
init = recv_id(1)
send({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
listed = recv_id(2)

def call(req_id, name, arguments):
    send({
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    })
    return recv_id(req_id)

# Scenario is selected by the first extra token after a sentinel, passed via env.
scenario = os.environ["WARDMEM_SMOKE_SCENARIO"]
out = {"initialize": init, "tools": [t.get("name") for t in listed.get("result", {}).get("tools", [])]}

if scenario == "agent":
    out["search_default"] = call(3, "memory_search", {"query": "release smoke", "namespace": "default"})
    out["propose"] = call(4, "memory_propose", {
        "namespace": "default",
        "title": "agent proposal",
        "body": "release smoke agent propose",
        "origin_kind": "agent",
    })
    out["write"] = call(5, "memory_write", {
        "namespace": "default",
        "title": "agent write",
        "body": "should be refused",
        "origin_kind": "agent",
    })
    out["search_foo"] = call(6, "memory_search", {"query": "release smoke", "namespace": "foo"})
elif scenario == "owner":
    out["write"] = call(3, "memory_write", {
        "namespace": "default",
        "title": "owner write",
        "body": "release smoke owner write",
        "origin_kind": "owner",
    })
elif scenario == "ns_foo":
    out["search_foo"] = call(3, "memory_search", {"query": "foo note", "namespace": "foo"})
    out["propose_foo"] = call(4, "memory_propose", {
        "namespace": "foo",
        "title": "foo proposal",
        "body": "widened namespace foo",
        "origin_kind": "agent",
    })
    out["search_default"] = call(5, "memory_search", {"query": "foo note", "namespace": "default"})
    out["propose_default"] = call(6, "memory_propose", {
        "namespace": "default",
        "title": "default refused",
        "body": "should be refused after widening to foo",
        "origin_kind": "agent",
    })
else:
    raise SystemExit(f"unknown scenario {scenario}")

proc.stdin.close()
try:
    proc.wait(timeout=5)
except subprocess.TimeoutExpired:
    proc.kill()
    proc.wait()
stderr = proc.stderr.read()
out["stderr"] = stderr
json.dump(out, sys.stdout)
PY
}

tool_text() {
  python3 -c '
import json,sys
msg=json.loads(sys.argv[1])
result=msg.get("result") or {}
content=result.get("content") or []
text=content[0].get("text") if content else ""
print(text)
print("ISERROR=" + str(bool(result.get("isError"))))
' "$1"
}

log ""
log "== a) no-token stdio is Agent on namespace default =="
AGENT_JSON="$(WARDMEM_SMOKE_SCENARIO=agent mcp_session)"
log "$AGENT_JSON"
python3 - "$AGENT_JSON" <<'PY' | tee -a "$LOG"
import json,sys
data=json.loads(sys.argv[1])
assert data["initialize"]["result"]["serverInfo"]["name"]
assert "memory_search" in data["tools"]
assert "memory_propose" in data["tools"]
print("tools/list count", len(data["tools"]))
PY

search_default="$(python3 -c 'import json,sys; print(json.dumps(json.loads(sys.argv[1])["search_default"]))' "$AGENT_JSON")"
propose="$(python3 -c 'import json,sys; print(json.dumps(json.loads(sys.argv[1])["propose"]))' "$AGENT_JSON")"
write="$(python3 -c 'import json,sys; print(json.dumps(json.loads(sys.argv[1])["write"]))' "$AGENT_JSON")"
search_foo="$(python3 -c 'import json,sys; print(json.dumps(json.loads(sys.argv[1])["search_foo"]))' "$AGENT_JSON")"

search_text="$(tool_text "$search_default")"
propose_text="$(tool_text "$propose")"
write_text="$(tool_text "$write")"
search_foo_text="$(tool_text "$search_foo")"
log "search default: $search_text"
log "propose: $propose_text"
log "write: $write_text"
log "search foo: $search_foo_text"

assert_contains "$search_text" '"hits"' "a) read on default works"
assert_contains "$propose_text" '"belief_state":"PROPOSED"' "a) memory_propose lands as PROPOSED"
assert_not_contains "$propose_text" '"belief_state":"ACTIVE"' "a) memory_propose is not ACTIVE"
assert_contains "$write_text" "unauthorized" "a) memory_write is refused as unauthorized"
assert_contains "$write_text" "ISERROR=True" "a) memory_write is a tool error"
if [[ "$search_foo_text" == *unauthorized* || "$search_foo_text" == *'"hits":[]'* ]]; then
  pass "a) search outside default is refused or empty"
else
  fail "a) search outside default is refused or empty"
  log "  got: $search_foo_text"
fi

log ""
log "== b) --owner writes ACTIVE and warns on stderr =="
OWNER_JSON="$(WARDMEM_SMOKE_SCENARIO=owner mcp_session --owner)"
log "$OWNER_JSON"
owner_write="$(python3 -c 'import json,sys; print(json.dumps(json.loads(sys.argv[1])["write"]))' "$OWNER_JSON")"
owner_stderr="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["stderr"])' "$OWNER_JSON")"
owner_text="$(tool_text "$owner_write")"
log "owner write: $owner_text"
log "owner stderr: $owner_stderr"
assert_contains "$owner_text" '"belief_state":"ACTIVE"' "b) --owner memory_write is ACTIVE"
assert_contains "$owner_text" '"trust_level":"verified"' "b) --owner memory_write is verified"
assert_contains "$owner_stderr" "WARNING:" "b) --owner prints WARNING on stderr"
assert_contains "$owner_stderr" "Owner" "b) WARNING mentions Owner"

log ""
log "== c) WARDMEM_STDIO_ROLE cannot grant owner or orchestrator =="
set +e
OWNER_ENV_OUT="$(WARDMEM_STDIO_ROLE=owner "$BIN" serve --vault "$VAULT" --data-dir "$DATA" --transport stdio </dev/null 2>&1)"
OWNER_ENV_STATUS=$?
ORCH_ENV_OUT="$(WARDMEM_STDIO_ROLE=orchestrator "$BIN" serve --vault "$VAULT" --data-dir "$DATA" --transport stdio </dev/null 2>&1)"
ORCH_ENV_STATUS=$?
set -e
log "owner env status=$OWNER_ENV_STATUS output=$OWNER_ENV_OUT"
log "orchestrator env status=$ORCH_ENV_STATUS output=$ORCH_ENV_OUT"
if [[ "$OWNER_ENV_STATUS" -ne 0 ]]; then
  pass "c) WARDMEM_STDIO_ROLE=owner fails startup"
else
  fail "c) WARDMEM_STDIO_ROLE=owner fails startup"
fi
assert_contains "$OWNER_ENV_OUT" "WARDMEM_STDIO_ROLE" "c) owner env error names WARDMEM_STDIO_ROLE"
assert_contains "$OWNER_ENV_OUT" "Owner and Orchestrator require CLI flags" "c) owner env error is clear"
if [[ "$ORCH_ENV_STATUS" -ne 0 ]]; then
  pass "c) WARDMEM_STDIO_ROLE=orchestrator fails startup"
else
  fail "c) WARDMEM_STDIO_ROLE=orchestrator fails startup"
fi
assert_contains "$ORCH_ENV_OUT" "WARDMEM_STDIO_ROLE" "c) orchestrator env error names WARDMEM_STDIO_ROLE"
assert_contains "$ORCH_ENV_OUT" "Owner and Orchestrator require CLI flags" "c) orchestrator env error is clear"

log ""
log "== d) --stdio-namespace foo widens Agent scope =="
FOO_JSON="$(WARDMEM_SMOKE_SCENARIO=ns_foo mcp_session --stdio-namespace foo)"
log "$FOO_JSON"
foo_search="$(python3 -c 'import json,sys; print(json.dumps(json.loads(sys.argv[1])["search_foo"]))' "$FOO_JSON")"
foo_propose="$(python3 -c 'import json,sys; print(json.dumps(json.loads(sys.argv[1])["propose_foo"]))' "$FOO_JSON")"
foo_default_search="$(python3 -c 'import json,sys; print(json.dumps(json.loads(sys.argv[1])["search_default"]))' "$FOO_JSON")"
foo_default_propose="$(python3 -c 'import json,sys; print(json.dumps(json.loads(sys.argv[1])["propose_default"]))' "$FOO_JSON")"
foo_search_text="$(tool_text "$foo_search")"
foo_propose_text="$(tool_text "$foo_propose")"
foo_default_search_text="$(tool_text "$foo_default_search")"
foo_default_propose_text="$(tool_text "$foo_default_propose")"
log "foo search: $foo_search_text"
log "foo propose: $foo_propose_text"
log "default search after widen: $foo_default_search_text"
log "default propose after widen: $foo_default_propose_text"
assert_contains "$foo_search_text" '"hits"' "d) search in foo works after --stdio-namespace foo"
assert_contains "$foo_propose_text" '"belief_state":"PROPOSED"' "d) propose in foo lands as PROPOSED"
if [[ "$foo_default_search_text" == *unauthorized* || "$foo_default_search_text" == *'"hits":[]'* ]]; then
  pass "d) default is outside the widened foo scope"
else
  fail "d) default is outside the widened foo scope"
  log "  got: $foo_default_search_text"
fi
assert_contains "$foo_default_propose_text" "unauthorized" "d) propose in default is refused after --stdio-namespace foo"

log ""
log "== e) cargo package and publish --dry-run =="
if [[ "${WARDMEM_SMOKE_SKIP_PACKAGE:-}" == "1" ]]; then
  log "skipping package checks"
else
  PKG_DIR="$WORKDIR/package"
  mkdir -p "$PKG_DIR"
  (
    cd "$ROOT"
    "${CARGO[@]}" package --locked
  ) | tee -a "$LOG"
  CRATE="$(ls -1 "$ROOT"/target/package/wardmem-0.7.0.crate | head -n1)"
  log "crate=$CRATE"
  tar -tzf "$CRATE" | tee "$WORKDIR/crate-list.txt" | tee -a "$LOG"
  # Cargo always adds Cargo.toml.orig and .cargo_vcs_info.json to the crate.
  UNWANTED="$(grep -E '(^|/)(\.git/|\.github/|docs/assets/|contrib/|target/|\.env$|tokens\.json|id_rsa|README\.ru\.md|server\.json|rust-toolchain\.toml)' "$WORKDIR/crate-list.txt" || true)"
  if [[ -z "$UNWANTED" ]]; then
    pass "e) packaged crate contains no unwanted files"
  else
    fail "e) packaged crate contains unwanted files"
    log "$UNWANTED"
  fi
  if grep -q 'wardmem-0.7.0/Cargo.toml' "$WORKDIR/crate-list.txt" && grep -q 'wardmem-0.7.0/src/main.rs' "$WORKDIR/crate-list.txt"; then
    pass "e) packaged crate contains Cargo.toml and sources"
  else
    fail "e) packaged crate contains Cargo.toml and sources"
  fi
  (
    cd "$ROOT"
    "${CARGO[@]}" publish --dry-run --locked
  ) | tee -a "$LOG"
  pass "e) cargo package --locked and cargo publish --dry-run --locked succeeded"
fi

log ""
log "summary: $PASS passed, $FAIL failed"
if [[ "$FAIL" -ne 0 ]]; then
  exit 1
fi
log "all checks passed"
