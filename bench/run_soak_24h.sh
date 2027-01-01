#!/usr/bin/env bash
# Run a 24-hour soak against a disposable local wardmem instance.
#
# Isolation:
#   * HTTP binds to 127.0.0.1 on PORT (default 18765). Port 8765 is refused.
#   * Vault and data live in a temporary directory created by the harness.
#   * The process never opens /var/lib/wardmem.
#
# Friendliness:
#   * nice -n 19, idle I/O class, affinity to at most two CPUs (see run_soak.sh).
#
# This script is documented for operators. Do not point it at a production store.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
export BINARY="${BINARY:-./target/release/wardmem}"
port="${PORT:-18765}"
if [[ "$port" == "8765" ]]; then
  echo "refusing reserved port 8765" >&2
  exit 2
fi
if [[ ! -x "$BINARY" ]]; then
  echo "BINARY is missing or not executable: $BINARY" >&2
  exit 2
fi
stamp=$(date -u +%F)
out="${OUTPUT:-bench/results/soak-24h-${stamp}.json}"
mkdir -p "$(dirname "$out")"
echo "24h soak: binary=$BINARY port=$port output=$out" >&2
exec "$root/bench/run_soak.sh" --duration 24h --port "$port" --output "$out" "$@"
