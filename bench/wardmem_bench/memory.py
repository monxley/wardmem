from pathlib import Path
import threading
import time

from .staging import Stage
from .synthetic import Workload, namespaces, measure, weighted


def rss(pid):
    result = {}
    for file, fields in [("status", ["VmRSS"]), ("smaps_rollup", ["Rss", "Pss"])]:
        try:
            for line in Path(f"/proc/{pid}/{file}").read_text().splitlines():
                name, _, value = line.partition(":")
                if name in fields:
                    result[name] = int(value.split()[0])
        except OSError:
            continue
    return result


def run(opts):
    work = Workload(opts)
    transport = "http" if opts.transport == "both" else opts.transport
    with Stage(opts, transport, namespaces(opts)) as stage:
        client = stage.client()
        work.preload(client, stage.namespaces, opts.dataset)
        pid = stage.process.pid
        idle = rss(pid)
        samples = []
        done = threading.Event()
        start = time.monotonic()

        def sample():
            while not done.is_set():
                samples.append(dict(seconds=time.monotonic()-start, **rss(pid)))
                done.wait(.5)

        thread = threading.Thread(target=sample)
        thread.start()
        ops = errors = 0
        try:
            while time.monotonic()-start < opts.duration:
                tool = weighted(work.rng, work.shape["operations"])
                errors += measure(client, tool, work.args(tool)) is None
                ops += 1
        finally:
            done.set()
            thread.join()
        peak = {k: max(s.get(k, 0) for s in [idle, *samples])
                for k in ("VmRSS", "Rss", "Pss") if any(k in s for s in [idle, *samples])}
        return dict(transport=transport, idle_kib=idle, samples_kib=samples,
                    peak_kib=peak, ops=ops, errors=errors)
