import json
import random
import statistics
import time

SENTENCES = [
    "The team reviewed the release plan and assigned the remaining tasks.",
    "На встрече обсудили макет и обновили план проверки.",
    "Please compare the draft with last week's report before publication.",
    "Группа внесла замечания в общий документ и согласовала сроки.",
    "The next review will cover delivery dates and support coverage.",
    "Для отчёта подготовили таблицу и краткое описание изменений.",
]


def weighted(rng, weights):
    return rng.choices(list(weights), weights=list(weights.values()))[0]


class Workload:
    def __init__(self, opts, worker=0):
        self.shape = json.loads(opts.shape.read_text())
        self.rng = random.Random(opts.seed + worker)
        self.worker = worker
        self.seq = 0
        self.ids = {}

    def body(self):
        q = self.rng.random()
        points = self.shape["sizes"]
        for (lo, a), (hi, b) in zip(points, points[1:]):
            if q <= hi:
                size = round(a + (b-a)*(q-lo)/(hi-lo))
                break
        else:
            raise ValueError("size distribution must end at 1")
        text = bytearray(b"Team review. ")
        while len(text) < size:
            text.extend(self.rng.choice(SENTENCES).encode() + b" ")
        return text[:size].decode(errors="ignore")

    def args(self, tool, ns=None, author=None):
        ns = ns or self.rng.choice(list(self.ids))
        args = dict(namespace=ns)
        if tool in ("memory_write", "memory_propose"):
            self.seq += 1
            args.update(title=f"Review {self.worker}-{self.seq}", body=self.body(),
                        origin_kind="owner" if tool == "memory_write" else "agent",
                        author=author or f"team-{self.worker}")
        elif tool == "memory_get":
            return dict(id=self.rng.choice(self.ids[ns]))
        elif tool == "memory_search":
            args.update(query=self.rng.choice(["review", "team", "план"]), limit=10)
        elif tool in ("changes_since", "active_rules_digest"):
            args["limit"] = 10
        elif tool != "memory_verify":
            raise ValueError("unknown operation")
        return args

    def preload(self, client, namespaces, count):
        for i in range(count):
            ns = namespaces[i % len(namespaces)]
            reply = client.call_tool("memory_write", self.args("memory_write", ns))
            if not reply["ok"] or reply["payload"].get("idempotent"):
                raise RuntimeError("preload failed")
            self.ids.setdefault(ns, []).append(reply["payload"]["id"])


def measure(client, tool, args):
    start = time.perf_counter_ns()
    reply = client.call_tool(tool, args)
    ms = (time.perf_counter_ns() - start) / 1e6
    payload = reply["payload"]
    if not reply["ok"] or (isinstance(payload, dict) and
                           (payload.get("idempotent") or payload.get("ok") is False)):
        return None
    return ms


def stats(values):
    data = sorted(v for v in values if v is not None)
    result = dict(ops=len(values), errors=len(values)-len(data))
    if data:
        if len(data) == 1:
            cuts = [data[0]] * 99
        else:
            cuts = statistics.quantiles(data, n=100, method="inclusive")
        result.update(p50=cuts[49], p95=cuts[94], p99=cuts[98],
                      mean=statistics.fmean(data), min=data[0], max=data[-1])
    return result


def namespaces(opts):
    return [f"bench-{i}" for i in range(min(opts.dataset, 32))]


def write_tool(opts):
    return "memory_write" if opts.write_role == "owner" else "memory_propose"
