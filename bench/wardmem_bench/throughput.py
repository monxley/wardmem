from concurrent.futures import ThreadPoolExecutor
import threading
import time

from .staging import Stage
from .synthetic import Workload, namespaces, measure, stats, write_tool


def run(opts):
    rows = []
    transport = "http" if opts.transport == "both" else opts.transport
    for tool in [write_tool(opts), "memory_search"]:
        for n in opts.levels:
            with Stage(opts, transport, namespaces(opts), n) as stage:
                seed = Workload(opts)
                owner = stage.client()
                seed.preload(owner, stage.namespaces, opts.dataset)
                role = opts.write_role if tool != "memory_search" else "owner"
                if transport == "http":
                    clients = [stage.client(role, i) for i in range(n)]
                else:
                    clients = [owner if role == "owner" else stage.client(role)] * n
                lock = threading.Lock()
                start = 0

                def begin():
                    nonlocal start
                    start = time.monotonic()

                ready = threading.Barrier(n, action=begin)

                def worker(i):
                    work = Workload(opts, i+1)
                    work.ids = seed.ids
                    values = []
                    ready.wait(timeout=30)
                    while time.monotonic() < start + opts.duration:
                        args = work.args(tool)
                        if transport == "http":
                            values.append(measure(clients[i], tool, args))
                        else:
                            before = time.monotonic()
                            with lock:
                                value = measure(clients[i], tool, args)
                            values.append(None if value is None else (time.monotonic()-before)*1000)
                    return values

                with ThreadPoolExecutor(n) as pool:
                    values = [v for batch in pool.map(worker, range(n)) for v in batch]
                elapsed = time.monotonic()-start
                metrics = stats(values)
                rows.append(dict(tool=tool, transport=transport, concurrency=n, seconds=elapsed,
                                 ops_s=(len(values)-metrics["errors"])/elapsed, **metrics))
    return rows
