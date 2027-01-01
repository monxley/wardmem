from collections import defaultdict
import json
import signal
import threading
import time

from .memory import rss
from .staging import Stage
from .synthetic import Workload, measure, stats, weighted


def run(opts):
    stop = threading.Event()
    old = signal.signal(signal.SIGTERM, lambda *_: stop.set())
    try:
        return exercise(opts, stop)
    finally:
        signal.signal(signal.SIGTERM, old)


def exercise(opts, stop):
    work = Workload(opts)
    spaces = list(work.shape["namespaces"])
    http = opts.transport == "http"
    windows = []
    path = opts.output.with_suffix(".samples.jsonl")
    with Stage(opts, opts.transport, spaces, opts.clients if http else 1) as stage:
        owner = stage.client()
        work.preload(owner, spaces, max(opts.dataset, len(spaces)))
        agents = [stage.client("agent", i) for i in range(opts.clients)] if http else []
        with path.open("x") as stream:
            start = left = due = time.monotonic()
            end = start + opts.duration
            while left < end and not stop.is_set():
                right = min(end, left + opts.window)
                calls = defaultdict(list)
                while not stop.is_set():
                    now = time.monotonic()
                    if now >= right:
                        break
                    if now < due:
                        stop.wait(min(right, due)-now)
                        continue
                    idx = work.rng.randrange(opts.clients)
                    ns = weighted(work.rng, work.shape["namespaces"])
                    tool = weighted(work.rng, work.shape["operations"])
                    client = agents[idx] if http and tool != "memory_write" else owner
                    args = work.args(tool, ns, f"agent-{idx}")
                    calls[tool].append(measure(client, tool, args))
                    due = max(due + 1/opts.rate, time.monotonic())
                now = time.monotonic()
                tools = {name: stats(values) for name, values in calls.items()}
                row = dict(seconds=now-start, duration=now-left, tools=tools,
                           ops=sum(t["ops"] for t in tools.values()),
                           errors=sum(t["errors"] for t in tools.values()),
                           rss_kib=rss(stage.process.pid))
                stream.write(json.dumps(row) + "\n")
                stream.flush()
                windows.append(row)
                left = now
            elapsed = time.monotonic()-start
        integrity = stage.verify()
    return dict(windows=windows, seconds=elapsed, stopped=stop.is_set(), verify=integrity,
                ops=sum(w["ops"] for w in windows), errors=sum(w["errors"] for w in windows))
