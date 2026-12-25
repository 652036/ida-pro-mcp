import http.client
import json
import os
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from ida_pro_mcp import server


class _FakeResponse:
    def __init__(self, status=200, reason="OK", body=b'{"jsonrpc":"2.0","result":{"ok":true},"id":1}'):
        self.status = status
        self.reason = reason
        self._body = body

    def read(self):
        return self._body


class _BaseFakeConnection:
    instances = []

    def __init__(self, host, port, timeout=30):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.request_calls = 0
        self.closed = False
        type(self).instances.append(self)

    @classmethod
    def reset(cls):
        cls.instances = []

    def request(self, method, path, body, headers):
        self.request_calls += 1

    def close(self):
        self.closed = True


class _ResponseFailureConnection(_BaseFakeConnection):
    def getresponse(self):
        raise TimeoutError("read timeout")


class _Http503Connection(_BaseFakeConnection):
    def getresponse(self):
        return _FakeResponse(status=503, reason="Service Unavailable", body=b"busy")


class _ConnectFailureConnection(_BaseFakeConnection):
    def request(self, method, path, body, headers):
        super().request(method, path, body, headers)
        raise ConnectionRefusedError("refused")


class DispatchProxyTransportTests(unittest.TestCase):
    def setUp(self):
        _ResponseFailureConnection.reset()
        _Http503Connection.reset()
        _ConnectFailureConnection.reset()
        self._old_host = server.IDA_HOST
        self._old_port = server.IDA_PORT
        server.IDA_HOST = "127.0.0.1"
        server.IDA_PORT = 13337

    def tearDown(self):
        server.IDA_HOST = self._old_host
        server.IDA_PORT = self._old_port

    def test_proxy_request_forwards_external_base_header(self):
        original_getter = server.get_current_request_external_base_url

        class _RecordingConnection(_BaseFakeConnection):
            def request(self, method, path, body, headers):
                super().request(method, path, body, headers)
                self.path = path
                self.headers = headers

            def getresponse(self):
                return _FakeResponse()

        _RecordingConnection.reset()
        server.get_current_request_external_base_url = lambda: "https://mcp.example.com/base"
        try:
            with patch("ida_pro_mcp.server.http.client.HTTPConnection", _RecordingConnection):
                server._proxy_to_ida(b"{}")
        finally:
            server.get_current_request_external_base_url = original_getter

        self.assertEqual(len(_RecordingConnection.instances), 1)
        self.assertEqual(
            _RecordingConnection.instances[0].headers.get("X-IDA-MCP-External-Base"),
            "https://mcp.example.com/base",
        )

    def test_proxy_to_ida_targets_module_default(self):
        class _RecordingConnection(_BaseFakeConnection):
            def request(self, method, path, body, headers):
                super().request(method, path, body, headers)

            def getresponse(self):
                return _FakeResponse()

        _RecordingConnection.reset()
        server.IDA_HOST = "10.0.0.50"
        server.IDA_PORT = 24680
        with patch("ida_pro_mcp.server.http.client.HTTPConnection", _RecordingConnection):
            server._proxy_to_ida(b"{}")
        self.assertEqual(
            (_RecordingConnection.instances[0].host, _RecordingConnection.instances[0].port),
            ("10.0.0.50", 24680),
        )

    def test_dispatch_proxy_does_not_retry_post_send_failures(self):
        request = {"jsonrpc": "2.0", "method": "tools/call", "params": {}, "id": 1}
        with patch("ida_pro_mcp.server.http.client.HTTPConnection", _ResponseFailureConnection):
            response = server.dispatch_proxy(request)

        self.assertIsNotNone(response)
        self.assertIn("error", response)
        self.assertIn("not retried automatically", response["error"]["message"])
        self.assertIn("read timeout", response["error"]["data"])
        self.assertEqual(len(_ResponseFailureConnection.instances), 1)
        self.assertEqual(_ResponseFailureConnection.instances[0].request_calls, 1)
        self.assertTrue(_ResponseFailureConnection.instances[0].closed)

    def test_dispatch_proxy_does_not_retry_http_503(self):
        request = {"jsonrpc": "2.0", "method": "tools/call", "params": {}, "id": 1}
        with patch("ida_pro_mcp.server.http.client.HTTPConnection", _Http503Connection):
            response = server.dispatch_proxy(request)

        self.assertIsNotNone(response)
        self.assertIn("error", response)
        self.assertIn("HTTP 503 Service Unavailable", response["error"]["data"])
        self.assertEqual(len(_Http503Connection.instances), 1)
        self.assertEqual(_Http503Connection.instances[0].request_calls, 1)
        self.assertTrue(_Http503Connection.instances[0].closed)

    def test_dispatch_proxy_does_not_retry_connection_failures(self):
        request = {"jsonrpc": "2.0", "method": "tools/call", "params": {}, "id": 1}
        with patch("ida_pro_mcp.server.http.client.HTTPConnection", _ConnectFailureConnection):
            response = server.dispatch_proxy(request)

        self.assertIsNotNone(response)
        self.assertIn("error", response)
        self.assertIn("refused", response["error"]["data"])
        self.assertEqual(len(_ConnectFailureConnection.instances), 1)
        self.assertEqual(_ConnectFailureConnection.instances[0].request_calls, 1)


class ProxyOutputHeaderHygieneTests(unittest.TestCase):
    def test_proxy_output_download_filters_hop_by_hop_and_duplicate_headers(self):
        payload = json.dumps({"ok": True, "items": [1, 2, 3]}).encode("utf-8")

        class _UpstreamOutputHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):
                pass

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "keep-alive")
                self.send_header("Keep-Alive", "timeout=5")
                self.send_header("Access-Control-Allow-Origin", "http://localhost:3000")
                self.send_header("Access-Control-Allow-Methods", "GET")
                self.send_header("X-Custom-Header", "preserved")
                self.end_headers()
                self.wfile.write(payload)

        upstream = ThreadingHTTPServer(("127.0.0.1", 0), _UpstreamOutputHandler)
        upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        upstream_thread.start()

        proxy_mcp = server.McpServer("proxy-header-test")
        proxy_mcp.serve(
            "127.0.0.1",
            0,
            background=True,
            threaded=True,
            request_handler=server.ProxyHttpRequestHandler,
        )
        proxy_port = proxy_mcp._http_server.server_address[1]

        old_host, old_port = server.IDA_HOST, server.IDA_PORT
        server.IDA_HOST = "127.0.0.1"
        server.IDA_PORT = upstream.server_address[1]
        try:
            conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
            try:
                conn.request(
                    "GET",
                    "/output/deadbeef-1234-5678-90ab-cdef01234567.json",
                    headers={"Origin": "http://localhost:3000"},
                )
                resp = conn.getresponse()
                body = resp.read()
                self.assertEqual(resp.status, 200)
                self.assertEqual(body, payload)

                acao = resp.headers.get_all("Access-Control-Allow-Origin", [])
                server_hdrs = resp.headers.get_all("Server", [])
                date_hdrs = resp.headers.get_all("Date", [])
                cl_hdrs = resp.headers.get_all("Content-Length", [])
                conn_hdrs = [v.lower() for v in resp.headers.get_all("Connection", [])]
                keep_alive_hdrs = resp.headers.get_all("Keep-Alive", [])
                te_hdrs = resp.headers.get_all("Transfer-Encoding", [])

                self.assertEqual(acao, ["http://localhost:3000"])
                self.assertEqual(len(server_hdrs), 1)
                self.assertEqual(len(date_hdrs), 1)
                self.assertEqual(cl_hdrs, [str(len(payload))])
                self.assertFalse(any("keep-alive" in v for v in conn_hdrs))
                self.assertEqual(keep_alive_hdrs, [])
                self.assertEqual(te_hdrs, [])
                self.assertEqual(resp.headers.get("X-Custom-Header"), "preserved")
            finally:
                conn.close()
        finally:
            server.IDA_HOST = old_host
            server.IDA_PORT = old_port
            proxy_mcp.stop()
            upstream.shutdown()
            upstream.server_close()


class StdioNonBlockingDispatchTests(unittest.TestCase):
    def _run_stdio_concurrency_check(self, srv, slow_request: dict, started: threading.Event, release: threading.Event):
        in_r, in_w = os.pipe()
        out_r, out_w = os.pipe()
        stdin_file = os.fdopen(in_r, "rb", buffering=0)
        stdout_file = os.fdopen(out_w, "wb", buffering=0)
        client_in = os.fdopen(in_w, "wb", buffering=0)
        client_out = os.fdopen(out_r, "rb", buffering=0)

        t = threading.Thread(target=srv.stdio, args=(stdin_file, stdout_file), daemon=True)
        t.start()
        try:
            client_in.write((json.dumps(slow_request) + "\n").encode("utf-8"))
            client_in.flush()
            self.assertTrue(started.wait(timeout=2.0), "slow handler did not start")

            t0 = time.monotonic()
            client_in.write(b'{"jsonrpc":"2.0","id":99,"method":"ping"}\n')
            client_in.flush()

            ping_resp = json.loads(client_out.readline().decode("utf-8"))
            ping_elapsed = time.monotonic() - t0
            self.assertEqual(ping_resp["id"], 99)
            self.assertEqual(ping_resp["result"], {})
            self.assertLess(ping_elapsed, 0.2)

            release.set()
            slow_resp = json.loads(client_out.readline().decode("utf-8"))
            self.assertEqual(slow_resp["id"], slow_request["id"])
            self.assertIn("result", slow_resp)
        finally:
            release.set()
            client_in.close()
            t.join(timeout=2.0)
            client_out.close()
            stdin_file.close()
            stdout_file.close()

    def test_slow_resources_read_does_not_block_stdio_ping_or_tools_call(self):
        srv = server.McpServer("stdio-slow-resource")
        started = threading.Event()
        release = threading.Event()

        @srv.resource("ida://slow")
        def slow_res() -> dict:
            started.set()
            release.wait(timeout=2.0)
            return {"slow": True}

        @srv.tool
        def quick_tool() -> dict:
            """Quick tool."""
            return {"quick": True}

        in_r, in_w = os.pipe()
        out_r, out_w = os.pipe()
        stdin_file = os.fdopen(in_r, "rb", buffering=0)
        stdout_file = os.fdopen(out_w, "wb", buffering=0)
        client_in = os.fdopen(in_w, "wb", buffering=0)
        client_out = os.fdopen(out_r, "rb", buffering=0)

        t = threading.Thread(target=srv.stdio, args=(stdin_file, stdout_file), daemon=True)
        t.start()
        try:
            client_in.write(
                b'{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"ida://slow"}}\n'
            )
            client_in.flush()
            self.assertTrue(started.wait(timeout=2.0))

            t0 = time.monotonic()
            client_in.write(b'{"jsonrpc":"2.0","id":2,"method":"ping"}\n')
            client_in.write(
                b'{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"quick_tool","arguments":{}}}\n'
            )
            client_in.write(
                b'{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}\n'
            )
            client_in.flush()

            first_two = [
                json.loads(client_out.readline().decode("utf-8")),
                json.loads(client_out.readline().decode("utf-8")),
            ]
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 0.2)
            by_id = {r["id"]: r for r in first_two}
            self.assertEqual(by_id[2]["result"], {})
            self.assertIn("result", by_id[3])

            release.set()
            slow_resp = json.loads(client_out.readline().decode("utf-8"))
            self.assertEqual(slow_resp["id"], 1)
            self.assertIn("result", slow_resp)
        finally:
            release.set()
            client_in.close()
            t.join(timeout=2.0)
            client_out.close()
            stdin_file.close()
            stdout_file.close()

    def test_slow_prompts_get_does_not_block_stdio_ping(self):
        srv = server.McpServer("stdio-slow-prompt-get")
        started = threading.Event()
        release = threading.Event()

        @srv.prompt
        def slow_prompt() -> str:
            """Slow prompt."""
            started.set()
            release.wait(timeout=2.0)
            return "done"

        self._run_stdio_concurrency_check(
            srv,
            {"jsonrpc": "2.0", "id": 10, "method": "prompts/get", "params": {"name": "slow_prompt"}},
            started,
            release,
        )

    def test_slow_prompts_list_does_not_block_stdio_ping(self):
        srv = server.McpServer("stdio-slow-prompt-list")
        started = threading.Event()
        release = threading.Event()
        orig_prompts_list = srv._mcp_prompts_list

        def slow_prompts_list(_meta=None):
            started.set()
            release.wait(timeout=2.0)
            return orig_prompts_list(_meta=_meta)

        srv.registry.methods["prompts/list"] = slow_prompts_list
        self._run_stdio_concurrency_check(
            srv,
            {"jsonrpc": "2.0", "id": 11, "method": "prompts/list"},
            started,
            release,
        )


if __name__ == "__main__":
    unittest.main()
