from . import guard_eval, latency, memory, throughput


def run(opts):
    return dict(guard=guard_eval.run(opts), latency=latency.run(opts),
                memory=memory.run(opts), throughput=throughput.run(opts))
