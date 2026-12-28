"""Regression tests for MCP protocol forwarding, supervisor stdio resilience,
/output download proxying, resource error codes, and payload bounds.
"""

from __future__ import annotations

import http.client
import importlib
import json
import os
import pathlib
import socket
import subprocess
import sys
import threading
import time
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from _mcp_spec_support import (
    McpHttpTestServer,
    McpServer,
    call_rpc,
    load_ida_rpc_module,
)
from test_perf_and_fixes import _mocked_ida_env
from ida_pro_mcp import idalib_supervisor as supmod
from ida_pro_mcp import server as server_mod


class _RunningHttpServer:
    """Context manager running an McpServer with a custom request handler on an ephemeral port."""

    def __init__(self, srv, *, request_handler=None):
        self.srv = srv
        self.request_handler = request_handler
        self.host = "127.0.0.1"
        self.port = 0

    def __enter__(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind((self.host, 0))
            self.port = s.getsockname()[1]
        kwargs = {"background": True, "threaded": True}
        if self.request_handler is not None:
            kwargs["request_handler"] = self.request_handler
        self.srv.serve(self.host, self.port, **kwargs)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                with socket.create_connection((self.host, self.port), timeout=0.2):
                    return self
            except OSError:
                time.sleep(0.02)
        raise TimeoutError(f"Server on {self.host}:{self.port} did not start")

    def __exit__(self, *_exc):
        self.srv.stop()

    def post_mcp(self, payload: dict, headers: dict[str, str] | None = None):
        hdrs = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if headers:
            hdrs.update(headers)
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5)
        try:
            conn.request("POST", "/mcp", body=json.dumps(payload).encode("utf-8"), headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            resp_headers = dict(resp.getheaders())
            body = json.loads(raw.decode("utf-8")) if raw.strip() else None
            return resp.status, resp_headers, body
        finally:
            conn.close()

    def get(self, path: str, headers: dict[str, str] | None = None):
        status, raw_headers, body = self.get_raw(path, headers=headers)
        return status, dict(raw_headers), body

    def get_raw(self, path: str, headers: dict[str, str] | None = None):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5)
        try:
            conn.request("GET", path, headers=headers or {})
            resp = conn.getresponse()
            return resp.status, resp.getheaders(), resp.read()
        finally:
            conn.close()


class _FakeAliveProc:
    def __init__(self, pid: int = 99999):
        self.pid = pid

    def poll(self):
        return None


def _make_worker_server_with_output_endpoint():
    """Create a real McpServer with rpc.py truncation and /output/<id>.json GET endpoint."""
    rpc = load_ida_rpc_module()
    worker_mcp = rpc.McpServer("worker-test")
    original = worker_mcp.registry.methods["tools/call"]

    def patched(name, arguments=None, _meta=None):
        response = original(name, arguments, _meta)
        return rpc._limit_output_response(response)

    worker_mcp.registry.methods["tools/call"] = patched

    @worker_mcp.tool
    def echo_data(value: str) -> dict:
        """Return structured payload."""
        return {"echo": value, "items": [1, 2, 3]}

    @worker_mcp.tool
    def huge_data() -> dict:
        """Return oversized payload to trigger /output/<id>.json caching."""
        return {"blob": "Z" * 65000, "tag": "huge"}

    class _WorkerOutputHandler(rpc.McpHttpRequestHandler):
        def do_GET(self):
            m = supmod._OUTPUT_PATH_RE.match(self.path.split("?", 1)[0])
            if m:
                output_id = m.group(1)
                cached = rpc.get_cached_output(output_id)
                if cached is None:
                    self.send_error(404, f"Output not found: {output_id}")
                    return
                body = json.dumps(cached).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_cors_headers()
                self.end_headers()
                self.wfile.write(body)
                return
            super().do_GET()

    return rpc, worker_mcp, _WorkerOutputHandler


class ProtocolVersionForwardingTests(unittest.TestCase):
    def test_server_proxy_forwards_negotiated_protocol_version_over_http(self):
        _, worker_mcp, worker_handler = _make_worker_server_with_output_endpoint()
        old_host, old_port = server_mod.IDA_HOST, server_mod.IDA_PORT
        old_stdio_proto = server_mod.mcp._stdio_protocol_version
        try:
            with (
                _RunningHttpServer(worker_mcp, request_handler=worker_handler) as worker_srv,
                _RunningHttpServer(
                    server_mod.mcp, request_handler=server_mod.ProxyHttpRequestHandler
                ) as proxy_srv,
            ):
                server_mod.IDA_HOST = worker_srv.host
                server_mod.IDA_PORT = worker_srv.port

                for version in ("2024-11-05", "2025-03-26"):
                    with self.subTest(protocol_version=version):
                        status, headers, init_body = proxy_srv.post_mcp(
                            {
                                "jsonrpc": "2.0",
                                "id": 1,
                                "method": "initialize",
                                "params": {
                                    "protocolVersion": version,
                                    "capabilities": {},
                                    "clientInfo": {"name": "legacy-client", "version": "1.0"},
                                },
                            }
                        )
                        self.assertEqual(status, 200)
                        self.assertEqual(init_body["result"]["protocolVersion"], version)
                        sid = headers.get("Mcp-Session-Id")
                        self.assertTrue(sid)

                        status, _, call_body = proxy_srv.post_mcp(
                            {
                                "jsonrpc": "2.0",
                                "id": 2,
                                "method": "tools/call",
                                "params": {"name": "echo_data", "arguments": {"value": version}},
                            },
                            headers={"Mcp-Session-Id": sid},
                        )
                        self.assertEqual(status, 200)
                        result = call_body["result"]
                        self.assertNotIn("structuredContent", result)
                        self.assertEqual(
                            json.loads(result["content"][0]["text"]),
                            {"echo": version, "items": [1, 2, 3]},
                        )

                # 2025-06-18 preserves structuredContent
                status, headers, init_body = proxy_srv.post_mcp(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-06-18",
                            "capabilities": {},
                            "clientInfo": {"name": "modern-client", "version": "1.0"},
                        },
                    }
                )
                self.assertEqual(status, 200)
                sid = headers.get("Mcp-Session-Id")
                status, _, call_body = proxy_srv.post_mcp(
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {"name": "echo_data", "arguments": {"value": "modern"}},
                    },
                    headers={"Mcp-Session-Id": sid},
                )
                self.assertEqual(status, 200)
                result = call_body["result"]
                self.assertEqual(
                    result["structuredContent"],
                    {"echo": "modern", "items": [1, 2, 3]},
                )
        finally:
            server_mod.IDA_HOST = old_host
            server_mod.IDA_PORT = old_port
            server_mod.mcp._stdio_protocol_version = old_stdio_proto
            server_mod._http_pool.close_all()

    def test_supervisor_forwards_protocol_version_and_proxies_output_download(self):
        _, worker_a_mcp, worker_a_handler = _make_worker_server_with_output_endpoint()
        _, worker_b_mcp, worker_b_handler = _make_worker_server_with_output_endpoint()

        old_sup = supmod.supervisor
        old_dispatch = supmod.mcp.registry.dispatch
        old_stdio_proto = supmod.mcp._stdio_protocol_version
        sup = supmod.IdalibSupervisor(supmod.mcp)
        supmod.supervisor = sup
        supmod.mcp.registry.dispatch = supmod.dispatch_supervisor
        try:
            with (
                _RunningHttpServer(worker_a_mcp, request_handler=worker_a_handler) as srv_a,
                _RunningHttpServer(worker_b_mcp, request_handler=worker_b_handler) as srv_b,
                _RunningHttpServer(
                    supmod.mcp, request_handler=supmod.SupervisorHttpRequestHandler
                ) as sup_srv,
            ):
                sup.sessions["sess_a"] = supmod.WorkerSession(
                    session_id="sess_a",
                    input_path="/tmp/a.bin",
                    filename="a.bin",
                    host=srv_a.host,
                    port=srv_a.port,
                    process=_FakeAliveProc(1001),
                )
                sup.sessions["sess_b"] = supmod.WorkerSession(
                    session_id="sess_b",
                    input_path="/tmp/b.bin",
                    filename="b.bin",
                    host=srv_b.host,
                    port=srv_b.port,
                    process=_FakeAliveProc(1002),
                )

                # Pre-2025-06-18 client gets full JSON in content[0].text
                for version in ("2024-11-05", "2025-03-26"):
                    with self.subTest(protocol_version=version):
                        status, hdrs, _ = sup_srv.post_mcp(
                            {
                                "jsonrpc": "2.0",
                                "id": 1,
                                "method": "initialize",
                                "params": {
                                    "protocolVersion": version,
                                    "capabilities": {},
                                    "clientInfo": {"name": "legacy", "version": "1.0"},
                                },
                            }
                        )
                        self.assertEqual(status, 200)
                        sid = hdrs["Mcp-Session-Id"]
                        status, _, call_body = sup_srv.post_mcp(
                            {
                                "jsonrpc": "2.0",
                                "id": 2,
                                "method": "tools/call",
                                "params": {
                                    "name": "echo_data",
                                    "arguments": {"database": "sess_a", "value": version},
                                },
                            },
                            headers={"Mcp-Session-Id": sid},
                        )
                        self.assertEqual(status, 200)
                        result = call_body["result"]
                        self.assertNotIn("structuredContent", result)
                        self.assertEqual(
                            json.loads(result["content"][0]["text"]),
                            {"echo": version, "items": [1, 2, 3]},
                        )

                # 2025-06-18 with X-IDA-MCP-External-Base -> download_url uses external base
                # and GET /output/<id>.json proxies from owning worker (sess_b)
                status, _, call_body = sup_srv.post_mcp(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": "huge_data",
                            "arguments": {"database": "sess_b"},
                        },
                    },
                    headers={
                        "Mcp-Protocol-Version": "2025-06-18",
                        "X-IDA-MCP-External-Base": "https://public.example.com/ida",
                    },
                )
                self.assertEqual(status, 200)
                result = call_body["result"]
                self.assertIn("structuredContent", result)
                meta = result["_meta"]["ida_mcp"]
                self.assertTrue(meta["output_truncated"])
                output_id = meta["output_id"]
                self.assertEqual(
                    meta["download_url"],
                    f"https://public.example.com/ida/output/{output_id}.json",
                )

                dl_status, dl_raw_headers, dl_body = sup_srv.get_raw(
                    f"/output/{output_id}.json",
                    headers={"Origin": "http://localhost:3000"},
                )
                self.assertEqual(dl_status, 200)
                self.assertEqual(
                    json.loads(dl_body.decode("utf-8")),
                    {"blob": "Z" * 65000, "tag": "huge"},
                )
                lower_names = [name.lower() for name, _ in dl_raw_headers]
                self.assertEqual(lower_names.count("access-control-allow-origin"), 1)
                self.assertEqual(lower_names.count("date"), 1)
                self.assertEqual(lower_names.count("server"), 1)
                self.assertEqual(lower_names.count("content-length"), 1)
                self.assertNotIn("transfer-encoding", lower_names)
                self.assertNotIn("connection", lower_names)
                self.assertNotIn("keep-alive", lower_names)
                dl_header_map = {name.lower(): val for name, val in dl_raw_headers}
                self.assertEqual(
                    dl_header_map["access-control-allow-origin"],
                    "http://localhost:3000",
                )
                self.assertEqual(dl_header_map["content-length"], str(len(dl_body)))

                # Chunked upstream response without Content-Length still gets exact
                # Content-Length and strips hop-by-hop + duplicate CORS/Date/Server headers
                chunked_payload = b'{"chunked":true}'
                with patch.object(
                    sup,
                    "proxy_output_download",
                    return_value=(
                        200,
                        "OK",
                        [
                            ("Content-Type", "application/json"),
                            ("Transfer-Encoding", "chunked"),
                            ("Connection", "keep-alive"),
                            ("Keep-Alive", "timeout=5"),
                            ("Date", "Thu, 01 Jan 1970 00:00:00 GMT"),
                            ("Server", "UpstreamWorker/1.0"),
                            ("Access-Control-Allow-Origin", "*"),
                            ("Access-Control-Allow-Methods", "GET"),
                        ],
                        chunked_payload,
                    ),
                ):
                    c_status, c_raw_headers, c_body = sup_srv.get_raw(
                        f"/output/{output_id}.json",
                        headers={"Origin": "http://localhost:3000"},
                    )
                self.assertEqual(c_status, 200)
                self.assertEqual(c_body, chunked_payload)
                c_lower_names = [name.lower() for name, _ in c_raw_headers]
                self.assertEqual(c_lower_names.count("access-control-allow-origin"), 1)
                self.assertEqual(c_lower_names.count("date"), 1)
                self.assertEqual(c_lower_names.count("server"), 1)
                self.assertEqual(c_lower_names.count("content-length"), 1)
                self.assertNotIn("transfer-encoding", c_lower_names)
                self.assertNotIn("connection", c_lower_names)
                self.assertNotIn("keep-alive", c_lower_names)
                self.assertNotIn("access-control-allow-methods", c_lower_names)
                c_header_map = {name.lower(): val for name, val in c_raw_headers}
                self.assertEqual(
                    c_header_map["access-control-allow-origin"],
                    "http://localhost:3000",
                )
                self.assertEqual(
                    c_header_map["content-length"], str(len(chunked_payload))
                )
                self.assertEqual(c_header_map["content-type"], "application/json")

                # Missing output ID returns 404
                miss_status, _, _ = sup_srv.get("/output/00000000-0000-0000-0000-000000000000.json")
                self.assertEqual(miss_status, 404)
        finally:
            sup.shutdown()
            supmod.supervisor = old_sup
            supmod.mcp.registry.dispatch = old_dispatch
            supmod.mcp._stdio_protocol_version = old_stdio_proto


class SupervisorNotificationAndValidationTests(unittest.TestCase):
    def test_notifications_produce_no_response_across_all_supervisor_handlers(self):
        sup = supmod.IdalibSupervisor(supmod.mcp)
        sup.worker_tools = lambda: [{"name": "decompile", "inputSchema": {"type": "object"}}]  # type: ignore[method-assign]
        sup.worker_resources = lambda _m: [{"uri": "ida://idb/metadata"}]  # type: ignore[method-assign]
        worker = supmod.WorkerSession(
            session_id="w1",
            input_path="/tmp/x",
            filename="x",
            host="127.0.0.1",
            port=12345,
            process=_FakeAliveProc(),
        )
        sup.sessions["w1"] = worker
        sup._worker_rpc = lambda *_a, **_kw: {"jsonrpc": "2.0", "result": {"ok": True}}  # type: ignore[method-assign]

        old_sup = supmod.supervisor
        supmod.supervisor = sup
        try:
            self.assertIsNone(supmod._handle_tools_list({"jsonrpc": "2.0", "method": "tools/list"}))
            self.assertIsNone(
                supmod._handle_resources_list({"jsonrpc": "2.0", "method": "resources/list"})
            )
            self.assertIsNone(
                supmod._handle_resource_templates_list(
                    {"jsonrpc": "2.0", "method": "resources/templates/list"}
                )
            )
            # tools/call notification: success path
            self.assertIsNone(
                supmod._handle_tools_call(
                    {
                        "jsonrpc": "2.0",
                        "method": "tools/call",
                        "params": {"name": "decompile", "arguments": {"database": "w1"}},
                    }
                )
            )
            # tools/call notification: missing session error path
            self.assertIsNone(
                supmod._handle_tools_call(
                    {
                        "jsonrpc": "2.0",
                        "method": "tools/call",
                        "params": {"name": "decompile", "arguments": {"database": "missing"}},
                    }
                )
            )
            # tools/call notification: timeout error path
            sup._worker_rpc = lambda *_a, **_kw: (_ for _ in ()).throw(socket.timeout("busy"))  # type: ignore[method-assign]
            self.assertIsNone(
                supmod._handle_tools_call(
                    {
                        "jsonrpc": "2.0",
                        "method": "tools/call",
                        "params": {"name": "decompile", "arguments": {"database": "w1"}},
                    }
                )
            )
        finally:
            supmod.supervisor = old_sup

    def test_resources_read_rejects_non_dict_params_with_minus_32602(self):
        for bad_params in (["list"], "string", 123, None, {}):
            with self.subTest(params=bad_params):
                resp = supmod._handle_resources_read(
                    {
                        "jsonrpc": "2.0",
                        "id": 10,
                        "method": "resources/read",
                        "params": bad_params,
                    }
                )
                self.assertIsNotNone(resp)
                self.assertEqual(resp["id"], 10)
                self.assertEqual(resp["error"]["code"], -32602)

                # Notification with invalid params still produces no response
                notif = supmod._handle_resources_read(
                    {
                        "jsonrpc": "2.0",
                        "method": "resources/read",
                        "params": bad_params,
                    }
                )
                self.assertIsNone(notif)

    def test_stdio_survives_unhandled_exception_in_non_tools_call_dispatch(self):
        srv = McpServer("stdio-exception-guard")
        orig_dispatch = srv.registry.dispatch

        def flaky_dispatch(req):
            if isinstance(req, dict) and req.get("method") == "boom":
                raise RuntimeError("unexpected crash")
            return orig_dispatch(req)

        srv.registry.dispatch = flaky_dispatch  # type: ignore[method-assign]

        in_r, in_w = os.pipe()
        out_r, out_w = os.pipe()
        stdin_file = os.fdopen(in_r, "rb", buffering=0)
        stdout_file = os.fdopen(out_w, "wb", buffering=0)
        client_in = os.fdopen(in_w, "wb", buffering=0)
        client_out = os.fdopen(out_r, "rb", buffering=0)

        t = threading.Thread(target=srv.stdio, args=(stdin_file, stdout_file), daemon=True)
        t.start()
        try:
            # Notification raising exception -> no response, loop stays alive
            client_in.write(b'{"jsonrpc":"2.0","method":"boom"}\n')
            # Request raising exception -> -32603, loop stays alive
            client_in.write(b'{"jsonrpc":"2.0","id":1,"method":"boom"}\n')
            # Follow-up ping -> succeeds
            client_in.write(b'{"jsonrpc":"2.0","id":2,"method":"ping"}\n')
            client_in.flush()

            r1 = json.loads(client_out.readline().decode("utf-8"))
            r2 = json.loads(client_out.readline().decode("utf-8"))
            self.assertEqual(r1["id"], 1)
            self.assertEqual(r1["error"]["code"], -32603)
            self.assertIn("unexpected crash", r1["error"]["message"])
            self.assertEqual(r2["id"], 2)
            self.assertEqual(r2["result"], {})
        finally:
            client_in.close()
            t.join(timeout=2.0)
            client_out.close()
            stdin_file.close()
            stdout_file.close()

    def test_supervisor_stdio_live_subprocess_does_not_block_or_crash(self):
        t0 = time.monotonic()
        proc = subprocess.Popen(
            [sys.executable, "-m", "ida_pro_mcp.idalib_supervisor", "--stdio"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        reqs = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "stdio-audit", "version": "1.0"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "method": "tools/list"},
            {"jsonrpc": "2.0", "method": "resources/list"},
            {"jsonrpc": "2.0", "method": "resources/templates/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": ["bad"]},
            {"jsonrpc": "2.0", "id": 4, "method": "ping"},
        ]
        payload = "".join(json.dumps(r) + "\n" for r in reqs).encode("utf-8")
        out, _err = proc.communicate(payload, timeout=15)
        elapsed = time.monotonic() - t0

        self.assertEqual(proc.returncode, 0)
        self.assertLess(elapsed, 15.0)
        responses = [json.loads(line) for line in out.decode("utf-8").splitlines() if line.strip()]
        self.assertEqual(len(responses), 4)
        by_id = {r["id"]: r for r in responses}
        self.assertEqual(by_id[1]["result"]["protocolVersion"], "2024-11-05")
        tool_names = {t["name"] for t in by_id[2]["result"]["tools"]}
        self.assertTrue({"idb_open", "idb_list", "idb_close"}.issubset(tool_names))
        self.assertEqual(by_id[3]["error"]["code"], -32602)
        self.assertEqual(by_id[4]["result"], {})

    def test_schema_worker_timeout_zero_or_negative_disables_timeout(self):
        for configured in (0.0, -1.0):
            with self.subTest(WORKER_SCHEMA_TIMEOUT_SEC=configured):
                sup = supmod.IdalibSupervisor(supmod.mcp)
                worker = supmod.WorkerSession(
                    session_id="schema",
                    input_path="",
                    filename="",
                    host="127.0.0.1",
                    port=12345,
                    process=_FakeAliveProc(),
                )
                seen_schema_timeouts: list[float | None] = []
                seen_rpc_timeouts: list[float | None] = []

                def fake_schema_or_idle(*, timeout=None):
                    seen_schema_timeouts.append(timeout)
                    return worker

                def fake_worker_rpc(_worker, payload, *, timeout=None):
                    seen_rpc_timeouts.append(timeout)
                    method = payload["method"]
                    if method == "tools/list":
                        return {"jsonrpc": "2.0", "id": 1, "result": {"tools": []}}
                    key = "resources" if method == "resources/list" else "resourceTemplates"
                    return {"jsonrpc": "2.0", "id": 1, "result": {key: []}}

                sup._schema_or_idle_worker = fake_schema_or_idle  # type: ignore[method-assign]
                sup._worker_rpc = fake_worker_rpc  # type: ignore[method-assign]

                with patch.object(supmod, "WORKER_SCHEMA_TIMEOUT_SEC", configured):
                    self.assertEqual(sup.worker_tools(), [])
                    self.assertEqual(sup.worker_resources("resources/list"), [])

                self.assertEqual(seen_schema_timeouts, [None, None])
                self.assertEqual(seen_rpc_timeouts, [None, None])


class ResourceErrorsTruncationAndBoundsTests(unittest.TestCase):
    def test_missing_struct_import_export_resources_return_minus_32002(self):
        with _mocked_ida_env() as stubs:
            class _FakeTinfo:
                def get_named_type(self, *_args):
                    return False

            stubs["ida_typeinf"].tinfo_t = _FakeTinfo
            stubs["ida_nalt"].get_import_module_qty = lambda: 0
            stubs["ida_entry"].get_entry_qty = lambda: 0

            ida_mcp = importlib.import_module("ida_pro_mcp.ida_mcp")
            srv = ida_mcp.MCP_SERVER

            for uri in (
                "ida://struct/NonExistentStruct",
                "ida://import/NonExistentImport",
                "ida://export/NonExistentExport",
            ):
                with self.subTest(uri=uri):
                    resp = srv.registry.dispatch(
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "resources/read",
                            "params": {"uri": uri},
                        }
                    )
                    self.assertIsNotNone(resp)
                    self.assertIn("error", resp)
                    self.assertEqual(resp["error"]["code"], -32002)
                    self.assertEqual(resp["error"]["data"]["uri"], uri)

    def test_oversized_resource_truncation_emits_valid_json_within_limit(self):
        srv = McpServer("resource-truncation")
        srv.resource_output_limit_max_chars = 500

        @srv.resource("ida://huge")
        def huge_resource() -> dict:
            return {"items": [{"name": f"sym_{i}", "desc": "A\"\\\n" * 20} for i in range(100)]}

        result = call_rpc(srv, "resources/read", uri="ida://huge")
        content = result["contents"][0]
        self.assertEqual(content["mimeType"], "application/json")
        self.assertLessEqual(len(content["text"]), 500)
        parsed = json.loads(content["text"])
        self.assertTrue(parsed["truncated"])
        self.assertEqual(parsed["uri"], "ida://huge")
        self.assertGreater(parsed["total_chars"], 500)
        self.assertEqual(parsed["max_chars"], 500)
        self.assertIsInstance(parsed["preview"], str)

        # Tiny max_chars edge case still produces valid JSON
        srv.resource_output_limit_max_chars = 25
        tiny = call_rpc(srv, "resources/read", uri="ida://huge")["contents"][0]
        self.assertLessEqual(len(tiny["text"]), 25)
        self.assertTrue(json.loads(tiny["text"])["truncated"])

    def test_types_and_structs_resources_are_bounded_with_truncation_metadata(self):
        with _mocked_ida_env() as stubs:
            class _FakeUdtData:
                is_union = False

            class _FakeTinfo:
                def __init__(self):
                    self._ord = 0

                def get_numbered_type(self, _til, ordinal):
                    self._ord = ordinal
                    return True

                def get_type_name(self):
                    return f"Type_{self._ord}"

                def is_udt(self):
                    return True

                def get_udt_details(self, _out):
                    return True

                def get_size(self):
                    return 16

                def __str__(self):
                    return f"struct Type_{self._ord}"

            stubs["ida_typeinf"].tinfo_t = _FakeTinfo
            stubs["ida_typeinf"].udt_type_data_t = _FakeUdtData
            stubs["ida_typeinf"].get_ordinal_limit = lambda *_args: 501  # 500 types/structs

            api_resources = importlib.import_module("ida_pro_mcp.ida_mcp.api_resources")

            types_res = api_resources.types_resource.__wrapped__()
            self.assertEqual(len(types_res["types"]), api_resources._MAX_RESOURCE_TYPES)
            self.assertEqual(types_res["total"], 500)
            self.assertTrue(types_res["truncated"])
            self.assertEqual(types_res["limit"], api_resources._MAX_RESOURCE_TYPES)
            self.assertLess(len(json.dumps(types_res)), 50000)

            structs_res = api_resources.structs_resource.__wrapped__()
            self.assertEqual(len(structs_res["structs"]), api_resources._MAX_RESOURCE_STRUCTS)
            self.assertEqual(structs_res["total"], api_resources._MAX_RESOURCE_STRUCTS + 1)
            self.assertGreaterEqual(structs_res["total"], len(structs_res["structs"]))
            self.assertFalse(structs_res["total_is_exact"])
            self.assertTrue(structs_res["truncated"])
            self.assertEqual(structs_res["limit"], api_resources._MAX_RESOURCE_STRUCTS)
            self.assertLess(len(json.dumps(structs_res)), 50000)

            # Non-truncated structs_resource reports exact total
            stubs["ida_typeinf"].get_ordinal_limit = lambda *_args: 6  # 5 structs
            small_structs = api_resources.structs_resource.__wrapped__()
            self.assertEqual(len(small_structs["structs"]), 5)
            self.assertEqual(small_structs["total"], 5)
            self.assertTrue(small_structs["total_is_exact"])
            self.assertFalse(small_structs["truncated"])

    def test_survey_binary_stays_under_50000_chars_on_2000_imports_and_250_entrypoints(self):
        with _mocked_ida_env() as stubs:
            stubs["idaapi"].FUNC_LIB = 1
            stubs["idaapi"].FUNC_THUNK = 2
            stubs["idaapi"].fl_CF = 17
            stubs["idaapi"].fl_CN = 19
            stubs["idaapi"].get_imagebase = lambda: 0x140000000
            stubs["idaapi"].get_func = lambda _ea: None
            stubs["idaapi"].get_name = lambda ea: f"fn_{ea:x}"
            stubs["ida_ida"].inf_get_procname = lambda: "metapc"
            stubs["ida_ida"].inf_is_64bit = lambda: True
            stubs["ida_ida"].inf_is_32bit_exactly = lambda: False
            stubs["ida_ida"].inf_get_min_ea = lambda: 0x140000000
            stubs["ida_ida"].inf_get_max_ea = lambda: 0x140100000
            stubs["ida_ida"].inf_get_omin_ea = lambda: 0x140000000
            stubs["ida_ida"].inf_get_omax_ea = lambda: 0x140100000
            stubs["ida_ida"].inf_is_be = lambda: False
            stubs["ida_nalt"].get_root_filename = lambda: "big_imports.exe"
            stubs["ida_nalt"].get_input_file_path = lambda: "/nonexistent/big_imports.exe"
            stubs["idc"].get_idb_path = lambda: "/tmp/big_imports.i64"
            stubs["idc"].get_name = lambda ea, _flags=0: f"fn_{ea:x}"
            stubs["idautils"].Segments = list
            stubs["idautils"].Functions = list
            stubs["idautils"].peutils_t = lambda: types.SimpleNamespace(header=lambda: b"")

            # 250 entrypoints
            stubs["ida_entry"].get_entry_qty = lambda: 250
            stubs["ida_entry"].get_entry_ordinal = lambda i: i + 1
            stubs["ida_entry"].get_entry = lambda ord_: 0x140001000 + ord_ * 16
            stubs["ida_entry"].get_entry_name = lambda ord_: f"ExportedEntry_{ord_}"

            # 2000 imports spread across categories
            import_prefixes = [
                "CryptHashData_",
                "WSASendSocket_",
                "CreateFileW_",
                "CreateProcessW_",
                "RegOpenKeyExW_",
                "GenericApiFunc_",
            ]
            stubs["ida_nalt"].get_import_module_qty = lambda: 1
            stubs["ida_nalt"].get_import_module_name = lambda _i: "KERNEL32.dll"

            def fake_enum_imports(_idx, cb):
                for j in range(2000):
                    prefix = import_prefixes[j % len(import_prefixes)]
                    if not cb(0x140050000 + j * 8, f"{prefix}{j}", j):
                        break

            stubs["ida_nalt"].enum_import_names = fake_enum_imports

            api_survey = importlib.import_module("ida_pro_mcp.ida_mcp.api_survey")
            api_survey._get_strings_cache = lambda: []

            res = api_survey.survey_binary.__wrapped__(detail_level="standard")
            serialized = json.dumps(res)

            self.assertLess(len(serialized), 50000)
            self.assertEqual(len(res["entrypoints"]), api_survey._MAX_SURVEY_ENTRYPOINTS)
            self.assertEqual(res["entrypoints_total"], 250)
            self.assertTrue(res["entrypoints_truncated"])

            expected_cats = {"crypto", "network", "file_io", "process", "registry", "other"}
            self.assertEqual(set(res["imports_by_category"].keys()), expected_cats)
            for cat, items in res["imports_by_category"].items():
                self.assertLessEqual(len(items), api_survey._MAX_SURVEY_IMPORTS_PER_CATEGORY)
            self.assertEqual(res["imports_total"], 2000)
            self.assertEqual(sum(res["imports_by_category_totals"].values()), 2000)
            self.assertTrue(res["imports_truncated"])
            self.assertIn("_note", res)


if __name__ == "__main__":
    unittest.main()
