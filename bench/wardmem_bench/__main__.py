import argparse
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import platform
import subprocess

from . import baseline, guard_eval, latency, memory, soak, throughput

ROOT = Path(__file__).resolve().parents[1]
RUN = dict(baseline=baseline.run, guard=guard_eval.run, latency=latency.run,
           memory=memory.run, throughput=lambda o: dict(runs=throughput.run(o)), soak=soak.run)


def duration(value):
    factor = {"s": 1, "m": 60, "h": 3600}.get(value[-1:])
    seconds = float(value[:-1] if factor else value) * (factor or 1)
    if seconds <= 0 or not math.isfinite(seconds):
        raise ValueError
    return seconds


def positive(value):
    if int(value) <= 0:
        raise ValueError
    return int(value)


def command(*args):
    try:
        return subprocess.check_output(args, text=True, stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def environment():
    cpu = next((s.split(":", 1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                if s.startswith("model name")), platform.machine())
    return dict(cpu_model=cpu, cpu_count=os.cpu_count(), cpu_affinity=sorted(os.sched_getaffinity(0)),
                mem_total_mb=int(Path("/proc/meminfo").read_text().split()[1])/1024,
                os=platform.freedesktop_os_release().get("PRETTY_NAME"), kernel=platform.release(),
                rustc=command("rustc", "--version"), python=platform.python_version(),
                load_before=os.getloadavg(), notes="Temporary store, rate limit disabled")


def validate(doc):
    schema = json.loads((ROOT / "results/schema.json").read_text())
    for key in (None, "environment", "wardmem"):
        node = schema["properties"][key] if key else schema
        value = doc[key] if key else doc
        if not isinstance(value, dict) or set(node["required"]) - value.keys():
            raise ValueError(f"Missing fields in {key or 'document'}")
    for key in ("config", "results"):
        if not isinstance(doc[key], dict):
            raise ValueError(f"Expected object for {key}")
    for rule in schema["allOf"]:
        if doc["kind"] == rule["if"]["properties"]["kind"]["const"]:
            required = rule["then"]["properties"]["results"]["required"]
            if set(required) - doc["results"].keys():
                raise ValueError("Missing result fields")
    if doc["schema_version"] != 1 or doc["kind"] not in RUN:
        raise ValueError("Unsupported document")


def main():
    parser = argparse.ArgumentParser()
    subs = parser.add_subparsers(dest="kind", required=True)
    render = subs.add_parser("render")
    render.add_argument("input", type=Path)
    render.add_argument("--output", type=Path)
    for kind in RUN:
        p = subs.add_parser(kind)
        p.add_argument("--binary", required=True, type=Path)
        p.add_argument("--output", type=Path)
        p.add_argument("--token-env", default="WARDMEM_BENCH_AUTH")
        p.add_argument("--serve-arg", action="append", default=[])
        p.add_argument("--port", type=int, default=0)
        if kind == "guard":
            continue
        p.add_argument("--seed", type=int, default=37)
        p.add_argument("--shape", type=Path, default=ROOT / "workloads/team_shape.json")
        p.add_argument("--dataset", type=positive, default=70 if kind == "soak" else 1000)
        both = kind in ("baseline", "latency")
        p.add_argument("--transport", choices=["http", "stdio"] + (["both"] if both else []),
                       default="both" if both else "http")
        if both or kind == "throughput":
            p.add_argument("--write-role", choices=["owner", "agent"], default="owner")
        if both:
            p.add_argument("--warmup", type=int, default=50)
            p.add_argument("--samples", type=positive, default=1000)
            p.add_argument("--writes", type=positive, default=300)
            p.add_argument("--changes", action="store_true")
        if kind in ("baseline", "throughput"):
            p.add_argument("--levels", type=lambda s: [positive(x) for x in s.split(",")],
                           default=[1, 2, 4, 8])
        if kind != "latency":
            p.add_argument("--duration", type=duration, default=2700 if kind == "soak" else 20)
        if kind == "soak":
            p.add_argument("--window", type=duration, default=300)
            p.add_argument("--rate", type=float, default=2)
            p.add_argument("--clients", type=positive, default=40)
    o = parser.parse_args()
    if o.kind == "render":
        from .render import markdown
        doc = json.loads(o.input.read_text())
        validate(doc)
        output = o.output or o.input.with_suffix(".md")
        with output.open("x") as stream:
            stream.write(markdown(doc))
        print(output)
        return
    if not 0 <= o.port <= 65535 or o.port == 8765:
        parser.error("unsafe or invalid port")
    if getattr(o, "warmup", 0) < 0 or not 0 < getattr(o, "rate", 1) < math.inf:
        parser.error("invalid warmup or rate")
    now = datetime.now(timezone.utc)
    o.output = o.output or ROOT / f"results/{o.kind}-{now.date()}.json"
    o.output.parent.mkdir(parents=True, exist_ok=True)
    if o.output.exists():
        parser.error("output exists, specify another --output")
    config = {k: v for k, v in vars(o).items() if k not in ("serve_arg", "token_env", "output", "binary", "shape")}
    config["extra_arg_count"] = len(o.serve_arg)
    if hasattr(o, "shape"):
        config["workload"] = json.loads(o.shape.read_text())
    doc = dict(schema_version=1, kind=o.kind, created_at=now.isoformat(),
               wardmem=dict(version=command(o.binary.resolve(), "--version"),
                            git_sha=command("git", "rev-parse", "HEAD")),
               environment=environment(), config=config, results=RUN[o.kind](o))
    validate(doc)
    with o.output.open("x") as stream:
        json.dump(doc, stream, indent=2, allow_nan=False)
        stream.write("\n")
    print(o.output)


if __name__ == "__main__":
    main()
