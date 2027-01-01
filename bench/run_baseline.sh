#!/usr/bin/env bash
set -euo pipefail
export BINARY="${BINARY:-./target/release/wardmem}"
count="${CPUS:-2}"
[[ "$count" =~ ^[12]$ ]] || { echo "CPUS must be 1 or 2" >&2; exit 2; }
cpus=$(python3 -c 'import os,sys; print(",".join(map(str, sorted(os.sched_getaffinity(0))[:int(sys.argv[1])])))' "$count")
exec nice -n 19 ionice -c3 taskset -c "$cpus" python3 -m bench.wardmem_bench baseline --binary "$BINARY" "$@"
