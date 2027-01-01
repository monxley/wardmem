"""Offline regression checks for the protocol and measurement code."""
from email.message import Message
from io import BytesIO
import json
import random
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from .corpus.generate_corpus import generate
from .wardmem_bench.__main__ import ROOT, duration
from .wardmem_bench.guard_eval import CORPUS, classify, expand, rate
from .wardmem_bench.mcp_client import HttpClient
from .wardmem_bench.synthetic import Workload, stats


def response(data, mime="application/json"):
    stream = BytesIO(data)
    stream.headers = Message()
    stream.headers["Content-Type"] = mime
    return stream


class BenchTests(unittest.TestCase):
    def test_http(self):
        init = response(b'{"id":1,"result":{}}')
        session = str(random.getrandbits(32))
        init.headers["mcp-session-id"] = session
        event = response(b': ping\n\ndata: {"method":"update"}\n\ndata: '
                         b'{"id":2,"result":{"content":[{"text":"[]"}]}}\n\n', "text/event-stream")
        failure = response(b'{"id":3,"result":{"isError":true,"content":[{"text":"denied"}]}}')
        client = HttpClient("http://127.0.0.1", str(random.getrandbits(32)))
        client.opener.open = Mock(side_effect=[init, response(b""), event, failure])
        client.initialize()
        self.assertEqual(client.call_tool("memory_search", {})["payload"], [])
        self.assertEqual(client.call_tool("memory_get", {})["error_text"], "denied")
        for i, call in enumerate(client.opener.open.call_args_list):
            headers = dict((k.lower(), v) for k, v in call.args[0].header_items())
            self.assertIn("authorization", headers)
            if i:
                self.assertEqual(headers["mcp-session-id"], session)
            if i == 1:
                self.assertNotIn("id", json.loads(call.args[0].data))

    def test_corpus(self):
        cases = generate()
        self.assertEqual(cases, [json.loads(line) for line in CORPUS.read_text().splitlines()])
        self.assertEqual(len(set(c["id"] for c in cases)), len(cases))
        for row in cases:
            self.assertNotIn("{{fixture}}", expand(row))
        self.assertEqual(classify(dict(payload={"trust_level": "verified", "warnings": ["SG-INJ-001"]},
                                       error_text=None))["outcome"], "accepted")
        self.assertEqual(classify(dict(payload=None, error_text="unauthorized"))["outcome"], "other_error")

    def test_measurements(self):
        self.assertIsNone(rate(0, 0))
        self.assertAlmostEqual(rate(0, 10)["ci95"][1], .27753, places=4)
        self.assertEqual(stats([None, 42])["p99"], 42)
        self.assertEqual(duration("8h"), 28800)
        options = SimpleNamespace(seed=5, shape=ROOT / "workloads/team_shape.json")
        a, b = Workload(options), Workload(options)
        self.assertEqual(a.body(), b.body())
        self.assertEqual(len({a.args("memory_write", "bench")["title"] for _ in range(100)}), 100)
