from http.client import HTTPException
import json
import subprocess
from urllib.request import Request, build_opener, ProxyHandler, HTTPRedirectHandler


class LocalOnly(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Client:
    seq = 0

    def request(self, method, params, notify=False):
        msg = dict(jsonrpc="2.0", method=method, params=params)
        if not notify:
            self.seq += 1
            msg["id"] = self.seq
        return self.exchange(json.dumps(msg, ensure_ascii=False).encode(), notify)

    def initialize(self):
        reply = self.request("initialize", dict(protocolVersion="2024-11-05",
                            capabilities={}, clientInfo=dict(name="wardmem-bench", version="0")))
        if "result" not in reply:
            raise RuntimeError("MCP initialization failed")
        self.request("notifications/initialized", {}, True)

    def call_tool(self, name: str, args: dict) -> dict:
        try:
            reply = self.request("tools/call", dict(name=name, arguments=args))
            if "error" in reply:
                error = reply["error"]["message"]
            else:
                result = reply["result"]
                content = result["content"][0]["text"]
                if not result.get("isError"):
                    return dict(ok=True, is_error=False, error_text=None, payload=json.loads(content))
                error = content
        except (HTTPException, OSError, ValueError, KeyError, TypeError, IndexError, EOFError) as exc:
            error = type(exc).__name__
        return dict(ok=False, is_error=True, error_text=error, payload=None)


class StdioClient(Client):
    def __init__(self, command, env):
        self.process = subprocess.Popen(command, env=env, stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    def exchange(self, data, notify):
        self.process.stdin.write(data + b"\n")
        self.process.stdin.flush()
        while not notify:
            line = self.process.stdout.readline()
            if not line:
                raise EOFError
            reply = json.loads(line)
            if reply.get("id") == self.seq:
                return reply


class HttpClient(Client):
    def __init__(self, url, credential):
        self.url = url + "/mcp"
        self.opener = build_opener(ProxyHandler({}), LocalOnly())
        self.headers = {"Accept": "application/json, text/event-stream",
                        "Content-Type": "application/json", "Authorization": "Bearer " + credential}

    def exchange(self, data, notify):
        with self.opener.open(Request(self.url, data, self.headers), timeout=60) as response:
            if session := response.headers.get("mcp-session-id"):
                self.headers["mcp-session-id"] = session
            if notify:
                return
            if response.headers.get_content_type() == "application/json":
                reply = json.load(response)
                if reply.get("id") != self.seq:
                    raise ValueError("Mismatched response ID")
                return reply
            for line in response:
                if line.startswith(b"data:") and line[5:].strip():
                    reply = json.loads(line[5:])
                    if reply.get("id") == self.seq:
                        return reply
            raise EOFError
