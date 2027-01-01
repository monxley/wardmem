from .staging import Stage
from .synthetic import Workload, namespaces, measure, stats, write_tool


def run(opts):
    result = {}
    tools = [write_tool(opts), "memory_search", "memory_get", "active_rules_digest", "memory_verify"]
    if opts.changes:
        tools.append("changes_since")
    for transport in (["stdio", "http"] if opts.transport == "both" else [opts.transport]):
        work = Workload(opts)
        result[transport] = {}
        with Stage(opts, transport, namespaces(opts)) as stage:
            owner = stage.client()
            work.preload(owner, stage.namespaces, opts.dataset)
            client = owner if opts.write_role == "owner" else stage.client("agent")
            for tool in tools:
                if tool == "memory_search" and opts.write_role == "agent":
                    client = stage.client()
                count = opts.writes if tool == tools[0] else opts.samples
                values = [measure(client, tool, work.args(tool)) for _ in range(opts.warmup + count)]
                result[transport][tool] = dict(**stats(values[opts.warmup:]),
                    warmup_errors=values[:opts.warmup].count(None), samples_ms=values[opts.warmup:])
    return result
