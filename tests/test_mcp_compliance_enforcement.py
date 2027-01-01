"""Comprehensive unit tests for MCP compliance across zeromcp, rpc, supervisor, and tools."""

import http.client
import importlib
import json
import logging
import os
import pathlib
import sys
import tempfile
import threading
import time
import unittest
from typing import Literal, TypedDict
from unittest import mock

from jsonschema import Draft202012Validator

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from _mcp_spec_support import (
    CALL_TOOL_RESULT_SCHEMA,
    McpHttpTestServer,
    McpServer,
    assert_schema,
    call_rpc,
    load_ida_rpc_module,
)
from test_perf_and_fixes import _mocked_ida_env
from ida_pro_mcp import idalib_supervisor as supmod
from ida_pro_mcp import server as server_mod


def _make_truncated_server():
    rpc = load_ida_rpc_module()
    srv = rpc.McpServer("compliance-truncation")
    original = srv.registry.methods["tools/call"]

    def patched(name, arguments=None, _meta=None):
        response = original(name, arguments, _meta)
        return rpc._limit_output_response(response)

    srv.registry.methods["tools/call"] = patched
    return rpc, srv


class OutputLimitAndSerializationTests(unittest.TestCase):
    def test_text_only_pre_2025_06_18_60kb_payload_is_truncated_and_cached(self):
        rpc, srv = _make_truncated_server()

        @srv.tool
        def big_blob() -> dict:
            """Return ~65 KB payload."""
            return {"data": "A" * 65000, "count": 1}

        srv._protocol_version.data = "2024-11-05"
        try:
            result = call_rpc(srv, "tools/call", name="big_blob", arguments={})
        finally:
            delattr(srv._protocol_version, "data")

        assert_schema(result, CALL_TOOL_RESULT_SCHEMA)
        self.assertNotIn("structuredContent", result)
        self.assertFalse(result["isError"])
        self.assertIn("_meta", result)
        meta = result["_meta"]["ida_mcp"]
        self.assertTrue(meta["output_truncated"])
        self.assertGreater(meta["total_chars"], rpc.OUTPUT_LIMIT_MAX_CHARS)

        total_text_len = sum(len(b["text"]) for b in result["content"])
        self.assertLessEqual(total_text_len, rpc.OUTPUT_LIMIT_MAX_CHARS)
        self.assertIn(meta["download_hint"], [b["text"] for b in result["content"]])

        cached = rpc.get_cached_output(meta["output_id"])
        self.assertEqual(cached, {"data": "A" * 65000, "count": 1})

    def test_http_2025_06_18_60kb_payload_is_truncated_and_cached(self):
        rpc, srv = _make_truncated_server()

        class _BigObj(TypedDict):
            data: str
            count: int

        @srv.tool
        def big_http() -> _BigObj:
            """Return ~65 KB payload."""
            return {"data": "B" * 65000, "count": 2}

        with McpHttpTestServer(srv) as harness:
            status, _, body = harness.post_jsonrpc(
                "tools/call",
                params={"name": "big_http", "arguments": {}},
                extra_headers={"Mcp-Protocol-Version": "2025-06-18"},
            )
        self.assertEqual(status, 200)
        result = body["result"]
        assert_schema(result, CALL_TOOL_RESULT_SCHEMA)
        self.assertIn("_meta", result)
        meta = result["_meta"]["ida_mcp"]
        self.assertTrue(meta["output_truncated"])
        self.assertLessEqual(
            len(json.dumps(result["structuredContent"])),
            rpc.OUTPUT_LIMIT_MAX_CHARS,
        )
        self.assertEqual(
            rpc.get_cached_output(meta["output_id"]),
            {"data": "B" * 65000, "count": 2},
        )

    def test_2025_06_18_non_legacy_small_reply_calls_json_dumps_once(self):
        _, srv = _make_truncated_server()

        class _SmallObj(TypedDict):
            name: str
            value: int

        @srv.tool
        def tiny() -> _SmallObj:
            """Return a small dict."""
            return {"name": "ok", "value": 7}

        req_bytes = json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "tiny", "arguments": {}},
        }).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Mcp-Protocol-Version": "2025-06-18",
        }
        jrpc_logger = logging.getLogger(srv.__class__.__module__.rsplit(".", 1)[0] + ".jsonrpc")
        old_level = jrpc_logger.level
        jrpc_logger.setLevel(logging.INFO)
        try:
            with (
                McpHttpTestServer(srv) as harness,
                mock.patch.dict(os.environ, {"IDA_MCP_LEGACY_DUAL_PAYLOAD": "0"}),
                mock.patch.object(json, "dumps", wraps=json.dumps) as dumps_spy,
            ):
                conn = http.client.HTTPConnection(harness.host, harness.port, timeout=5)
                try:
                    conn.request("POST", "/mcp", body=req_bytes, headers=headers)
                    resp = conn.getresponse()
                    self.assertEqual(resp.status, 200)
                    payload = json.loads(resp.read())
                finally:
                    conn.close()
                self.assertEqual(payload["result"]["structuredContent"], {"name": "ok", "value": 7})
                self.assertEqual(dumps_spy.call_count, 1)
        finally:
            jrpc_logger.setLevel(old_level)

    def test_2025_06_18_non_legacy_astral_unicode_payload_is_truncated_and_cached(self):
        rpc, srv = _make_truncated_server()

        # Each astral codepoint (U+1F600) has len == 1 in Python str, but expands to
        # 12 ASCII chars ("\ud83d\ude00") under json.dumps(..., ensure_ascii=True).
        # 5000 emoji => ~60000 serialized chars (> 50000 limit), which a 6x bound would miss.
        astral_payload = {"data": "\U0001f600" * 5000}
        self.assertGreater(len(json.dumps(astral_payload)), rpc.OUTPUT_LIMIT_MAX_CHARS)
        self.assertTrue(rpc._exceeds_json_char_limit(astral_payload, rpc.OUTPUT_LIMIT_MAX_CHARS))

        @srv.tool
        def big_emoji() -> dict:
            """Return >50KB JSON via astral Unicode surrogate pairs."""
            return astral_payload

        with (
            McpHttpTestServer(srv) as harness,
            mock.patch.dict(os.environ, {"IDA_MCP_LEGACY_DUAL_PAYLOAD": "0"}),
        ):
            status, _, body = harness.post_jsonrpc(
                "tools/call",
                params={"name": "big_emoji", "arguments": {}},
                extra_headers={"Mcp-Protocol-Version": "2025-06-18"},
            )
        self.assertEqual(status, 200)
        result = body["result"]
        assert_schema(result, CALL_TOOL_RESULT_SCHEMA)
        self.assertIn("_meta", result)
        meta = result["_meta"]["ida_mcp"]
        self.assertTrue(meta["output_truncated"])
        self.assertEqual(rpc.get_cached_output(meta["output_id"]), astral_payload)

    def test_limit_text_only_response_handles_legacy_payload_with_none_serialized(self):
        rpc = load_ida_rpc_module()
        payload = rpc._LegacyDualPayload(
            {"content": [{"type": "text", "text": "X" * 65000}], "isError": False},
            None,
        )
        limited = rpc._limit_output_response(payload)
        self.assertIn("_meta", limited)
        self.assertTrue(limited["_meta"]["ida_mcp"]["output_truncated"])
        self.assertEqual(
            rpc.get_cached_output(limited["_meta"]["ida_mcp"]["output_id"]),
            "X" * 65000,
        )


class ToolErrorResultComplianceTests(unittest.TestCase):
    def test_all_10_tools_emit_is_error_true_with_preserved_json_fields(self):
        with _mocked_ida_env() as stubs:
            # Configure stubs for deterministic error and success paths
            stubs["idc"].BADADDR = 0xFFFFFFFFFFFFFFFF
            stubs["idc"].get_bookmark = lambda slot: 0x2000 + slot  # all slots occupied with other addresses
            stubs["idc"].put_bookmark = lambda *args: True
            stubs["idaapi"].get_func = lambda ea: None
            stubs["idaapi"].getseg = lambda ea: None
            stubs["idaapi"].BADADDR = 0xFFFFFFFFFFFFFFFF
            stubs["idaapi"].get_name_ea = lambda _from, _name: 0xFFFFFFFFFFFFFFFF
            stubs["ida_funcs"].get_func = lambda ea: None

            ida_mcp = importlib.import_module("ida_pro_mcp.ida_mcp")
            api_analysis = importlib.import_module("ida_pro_mcp.ida_mcp.api_analysis")
            api_sigmaker = importlib.import_module("ida_pro_mcp.ida_mcp.api_sigmaker")
            api_core = importlib.import_module("ida_pro_mcp.ida_mcp.api_core")
            srv = ida_mcp.MCP_SERVER

            def call_tool(name: str, arguments: dict) -> dict:
                resp = srv.registry.dispatch({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": name, "arguments": arguments},
                })
                self.assertIsNotNone(resp)
                self.assertIn("result", resp, f"Expected tool result for {name}, got {resp}")
                return resp["result"]

            # 1. add_bookmark (no free slot -> isError: true)
            res = call_tool("add_bookmark", {"addr": "0x1000", "name": "bm"})
            self.assertTrue(res["isError"])
            parsed = json.loads(res["content"][0]["text"])
            self.assertEqual(parsed["error"], "No free bookmark slot")
            self.assertFalse(parsed["ok"])

            # Success path for add_bookmark -> isError: false
            stubs["idc"].get_bookmark = lambda slot: stubs["idc"].BADADDR if slot == 0 else 0x2000
            ok_bm = call_tool("add_bookmark", {"addr": "0x1000", "name": "bm"})
            self.assertFalse(ok_bm["isError"])

            # 2. analyze_function (unresolvable address -> isError: true)
            res = call_tool("analyze_function", {"addr": "nonexistent_sym_xyz"})
            self.assertTrue(res["isError"])
            parsed = json.loads(res["content"][0]["text"])
            self.assertEqual(parsed["addr"], "nonexistent_sym_xyz")
            self.assertIn("error", parsed)

            # 3. analyze_component (empty list & unresolvable addr -> isError: true)
            res = call_tool("analyze_component", {"addrs": ""})
            self.assertTrue(res["isError"])
            self.assertEqual(json.loads(res["content"][0]["text"])["error"], "Empty address list")

            res = call_tool("analyze_component", {"addrs": ["bad_sym_xyz"]})
            self.assertTrue(res["isError"])
            self.assertIn("Cannot resolve address", json.loads(res["content"][0]["text"])["error"])

            # 4. diff_before_after (invalid action & no function -> isError: true)
            res = call_tool(
                "diff_before_after",
                {"addr": "0x1000", "action": "bogus_action", "action_args": {}},
            )
            self.assertTrue(res["isError"])
            self.assertIn("Invalid action", json.loads(res["content"][0]["text"])["error"])

            res = call_tool(
                "diff_before_after",
                {"addr": "0x1000", "action": "rename_func", "action_args": {"name": "foo"}},
            )
            self.assertTrue(res["isError"])
            self.assertIn("No function", json.loads(res["content"][0]["text"])["error"])

            # 5. trace_data_flow (invalid direction & unresolvable addr -> isError: true)
            res = call_tool("trace_data_flow", {"addr": "0x1000", "direction": "sideways"})
            self.assertTrue(res["isError"])
            self.assertIn("direction must be", json.loads(res["content"][0]["text"])["error"])

            res = call_tool("trace_data_flow", {"addr": "bad_sym_xyz", "direction": "forward"})
            self.assertTrue(res["isError"])
            self.assertIn("error", json.loads(res["content"][0]["text"]))

            # 6. decompile (decompilation failed -> isError: true)
            with mock.patch.object(
                api_analysis,
                "decompile_function_with_cfunc",
                return_value=(None, None, "Hex-Rays unavailable"),
            ):
                res = call_tool("decompile", {"addr": "0x1000"})
            self.assertTrue(res["isError"])
            parsed = json.loads(res["content"][0]["text"])
            self.assertEqual(parsed["error"], "Hex-Rays unavailable")
            self.assertIsNone(parsed["code"])
            self.assertEqual(parsed["cursor"], {"done": True})

            # 7. disasm (no segment -> isError: true)
            res = call_tool("disasm", {"addr": "0x1000"})
            self.assertTrue(res["isError"])
            parsed = json.loads(res["content"][0]["text"])
            self.assertEqual(parsed["error"], "No segment found")
            self.assertIsNone(parsed["asm"])

            # 8. find_regex (invalid regex -> isError: true; valid regex -> isError: false)
            res = call_tool("find_regex", {"pattern": "[unclosed"})
            self.assertTrue(res["isError"])
            parsed = json.loads(res["content"][0]["text"])
            self.assertIn("Invalid regex", parsed["error"])
            self.assertEqual(parsed["matches"], [])

            with mock.patch.object(api_core, "_get_strings_cache", return_value=[(0x1000, "hello")]):
                ok_re = call_tool("find_regex", {"pattern": "hello"})
            self.assertFalse(ok_re["isError"])

            # 9. search_text (invalid include, invalid regex, invalid start/end -> isError: true)
            res = call_tool("search_text", {"pattern": "mov", "include": "bogus"})
            self.assertTrue(res["isError"])
            self.assertIn("invalid include", json.loads(res["content"][0]["text"])["error"])

            res = call_tool("search_text", {"pattern": "[unclosed", "regex": True})
            self.assertTrue(res["isError"])
            self.assertIn("invalid regex", json.loads(res["content"][0]["text"])["error"])

            with mock.patch.object(api_core, "_exec_segments", return_value=[(0x1000, 0x2000)]):
                res = call_tool("search_text", {"pattern": "mov", "start": "bad_start_sym"})
                self.assertTrue(res["isError"])
                self.assertIn("invalid start", json.loads(res["content"][0]["text"])["error"])

                res = call_tool("search_text", {"pattern": "mov", "end": "bad_end_sym"})
                self.assertTrue(res["isError"])
                self.assertIn("invalid end", json.loads(res["content"][0]["text"])["error"])

            # 10. make_signature_for_range (exception -> isError: true)
            with (
                mock.patch.object(api_sigmaker._sm, "SignatureMaker", return_value=mock.MagicMock()),
                mock.patch.object(api_sigmaker, "_resolve_addr", side_effect=ValueError("bad range")),
            ):
                res = call_tool("make_signature_for_range", {"start": "0x1000", "end": "0x1010"})
            self.assertTrue(res["isError"])
            parsed = json.loads(res["content"][0]["text"])
            self.assertEqual(parsed["error"], "bad range")
            self.assertEqual(parsed["query"], "0x1000-0x1010")


class AsyncCancellationTests(unittest.TestCase):
    def test_stdio_notifications_cancelled_does_not_block_reader_loop(self):
        srv = McpServer("stdio-cancel-nonblock")
        cancel_entered = threading.Event()
        release_cancel = threading.Event()

        def slow_cancel(requestId, reason=None):
            cancel_entered.set()
            release_cancel.wait(timeout=2.0)

        srv.registry.methods["notifications/cancelled"] = slow_cancel

        in_r, in_w = os.pipe()
        out_r, out_w = os.pipe()
        stdin_file = os.fdopen(in_r, "rb", buffering=0)
        stdout_file = os.fdopen(out_w, "wb", buffering=0)
        client_in = os.fdopen(in_w, "wb", buffering=0)
        client_out = os.fdopen(out_r, "rb", buffering=0)

        t = threading.Thread(target=srv.stdio, args=(stdin_file, stdout_file), daemon=True)
        t.start()
        try:
            t0 = time.perf_counter()
            client_in.write(
                json.dumps({
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": {"requestId": 1, "reason": "stop"},
                }).encode("utf-8") + b"\n"
            )
            client_in.write(
                json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping"}).encode("utf-8") + b"\n"
            )
            client_in.flush()

            ping_resp = json.loads(client_out.readline().decode("utf-8"))
            elapsed_ms = (time.perf_counter() - t0) * 1000
            self.assertEqual(ping_resp["id"], 99)
            self.assertEqual(ping_resp["result"], {})
            self.assertLess(elapsed_ms, 50.0, f"stdio reader blocked for {elapsed_ms:.1f}ms")
            self.assertTrue(cancel_entered.wait(timeout=1.0))
        finally:
            release_cancel.set()
            client_in.close()
            t.join(timeout=2.0)
            client_out.close()
            stdin_file.close()
            stdout_file.close()

    def test_server_and_supervisor_cancellation_forwarding_is_non_blocking_and_concurrent(self):
        release = threading.Event()

        def blocking_proxy(payload, timeout=None):
            release.wait(timeout=2.0)
            return None

        with mock.patch.object(server_mod, "_proxy_to_ida", side_effect=blocking_proxy):
            t0 = time.perf_counter()
            res = server_mod.dispatch_proxy({
                "jsonrpc": "2.0",
                "method": "notifications/cancelled",
                "params": {"requestId": 10},
            })
            elapsed_ms = (time.perf_counter() - t0) * 1000
        release.set()
        self.assertIsNone(res)
        self.assertLess(elapsed_ms, 50.0, f"server dispatch_proxy blocked for {elapsed_ms:.1f}ms")

        # Supervisor fan-out across 3 slow workers must return immediately (< 50ms)
        class _FakeProc:
            pid = 1
            def poll(self):
                return None

        sup = supmod.IdalibSupervisor(supmod.McpServer("sup-fanout"))
        started_workers: list[str] = []
        started_lock = threading.Lock()
        all_started = threading.Event()
        release_workers = threading.Event()

        for i in range(3):
            sid = f"w{i}"
            sup.sessions[sid] = supmod.WorkerSession(
                session_id=sid,
                input_path=f"/tmp/b{i}",
                filename=f"b{i}",
                host="127.0.0.1",
                port=20000 + i,
                process=_FakeProc(),
            )

        def slow_worker_rpc(worker, payload, timeout=None):
            with started_lock:
                started_workers.append(worker.session_id)
                if len(started_workers) == 3:
                    all_started.set()
            release_workers.wait(timeout=2.0)
            return {}

        sup._worker_rpc = slow_worker_rpc  # type: ignore[method-assign]
        t0 = time.perf_counter()
        futures = sup.forward_cancellation({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": 77},
        })
        elapsed_ms = (time.perf_counter() - t0) * 1000
        self.assertLess(elapsed_ms, 50.0, f"forward_cancellation blocked for {elapsed_ms:.1f}ms")
        self.assertTrue(all_started.wait(timeout=1.0), "All 3 workers should run concurrently")
        release_workers.set()
        for f in futures:
            f.result(timeout=2.0)


class ResourceReadAndRegexTests(unittest.TestCase):
    def test_resource_regex_escapes_literal_metacharacters(self):
        srv = McpServer("res-regex")

        @srv.resource("ida://v1.0/item+list/{item_id}")
        def read_item(item_id: str) -> dict:
            return {"id": item_id}

        # Exact literal match succeeds
        ok = srv.registry.dispatch({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "resources/read",
            "params": {"uri": "ida://v1.0/item+list/abc"},
        })
        self.assertIn("result", ok)
        self.assertEqual(json.loads(ok["result"]["contents"][0]["text"]), {"id": "abc"})

        # Metacharacter '.' must NOT match 'X', and '+' must NOT match repeated 'm'
        for bad_uri in (
            "ida://v1X0/item+list/abc",
            "ida://v1.0/itemmmlist/abc",
        ):
            err = srv.registry.dispatch({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "resources/read",
                "params": {"uri": bad_uri},
            })
            self.assertIn("error", err)
            self.assertEqual(err["error"]["code"], -32002)

    def test_missing_and_failing_resources_return_jsonrpc_32002(self):
        srv = McpServer("res-err")

        @srv.resource("ida://boom")
        def boom() -> dict:
            raise RuntimeError("backend failed")

        missing = srv.registry.dispatch({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "resources/read",
            "params": {"uri": "ida://does-not-exist"},
        })
        self.assertIn("error", missing)
        self.assertEqual(missing["error"]["code"], -32002)

        failing = srv.registry.dispatch({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "resources/read",
            "params": {"uri": "ida://boom"},
        })
        self.assertIn("error", failing)
        self.assertEqual(failing["error"]["code"], -32002)

    def test_oversized_resource_payload_is_truncated_to_max_chars(self):
        rpc = load_ida_rpc_module()
        srv = McpServer("res-limit")

        @srv.resource("ida://huge")
        def huge() -> dict:
            return {"blob": "Z" * 80000}

        resp = srv.registry.dispatch({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "resources/read",
            "params": {"uri": "ida://huge"},
        })
        self.assertIn("result", resp)
        text = resp["result"]["contents"][0]["text"]
        self.assertLessEqual(len(text), rpc.OUTPUT_LIMIT_MAX_CHARS)
        self.assertIn("truncated", text)


class HttpNegotiationSseAndParsingTests(unittest.TestCase):
    def test_sse_202_returns_empty_body_and_zero_content_length(self):
        srv = McpServer("sse-202")
        with McpHttpTestServer(srv) as harness:
            # Open SSE stream to obtain session_id
            sse_conn = http.client.HTTPConnection(harness.host, harness.port, timeout=5)
            try:
                sse_conn.request("GET", "/sse", headers={"Accept": "text/event-stream"})
                sse_resp = sse_conn.getresponse()
                self.assertEqual(sse_resp.status, 200)
                endpoint_line = b""
                for _ in range(10):
                    line = sse_resp.readline()
                    if line.startswith(b"data: "):
                        endpoint_line = line[len(b"data: "):].strip()
                        break
                self.assertTrue(endpoint_line, "Missing SSE endpoint event")
                endpoint_path = endpoint_line.decode("utf-8")

                # POST a ping to the SSE session endpoint
                post_conn = http.client.HTTPConnection(harness.host, harness.port, timeout=5)
                try:
                    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode("utf-8")
                    post_conn.request(
                        "POST",
                        endpoint_path,
                        body=payload,
                        headers={"Content-Type": "application/json"},
                    )
                    post_resp = post_conn.getresponse()
                    post_body = post_resp.read()
                finally:
                    post_conn.close()

                self.assertEqual(post_resp.status, 202)
                self.assertEqual(post_resp.getheader("Content-Length"), "0")
                self.assertEqual(post_body, b"")
            finally:
                sse_conn.close()

    def test_handle_mcp_post_parses_json_once(self):
        srv = McpServer("single-parse")
        with McpHttpTestServer(srv) as harness:
            req_bytes = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode("utf-8")
            with mock.patch.object(json, "loads", wraps=json.loads) as loads_spy:
                conn = http.client.HTTPConnection(harness.host, harness.port, timeout=5)
                try:
                    conn.request(
                        "POST",
                        "/mcp",
                        body=req_bytes,
                        headers={
                            "Content-Type": "application/json",
                            "Accept": "application/json, text/event-stream",
                        },
                    )
                    resp = conn.getresponse()
                    raw = resp.read()
                finally:
                    conn.close()
            self.assertEqual(resp.status, 200)
            self.assertEqual(loads_spy.call_count, 1)
            self.assertEqual(json.loads(raw)["result"], {})

    def test_http_negotiates_mcp_protocol_version_dynamically(self):
        srv = McpServer("proto-neg")

        @srv.tool
        def greet() -> dict:
            """Return greeting."""
            return {"msg": "hi"}

        with McpHttpTestServer(srv) as harness:
            # 1. Initialize session with 2024-11-05 -> session remembers 2024-11-05
            status, hdrs, init_body = harness.post_jsonrpc(
                "initialize",
                params={
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "old-client", "version": "1.0"},
                },
            )
            self.assertEqual(status, 200)
            self.assertEqual(init_body["result"]["protocolVersion"], "2024-11-05")
            session_id = next(v for k, v in hdrs.items() if k.lower() == "mcp-session-id")

            # Subsequent tools/call with that session uses 2024-11-05 (no structuredContent)
            _, _, call_old = harness.post_jsonrpc(
                "tools/call",
                params={"name": "greet", "arguments": {}},
                extra_headers={"Mcp-Session-Id": session_id},
            )
            self.assertNotIn("structuredContent", call_old["result"])
            self.assertEqual(json.loads(call_old["result"]["content"][0]["text"]), {"msg": "hi"})

            # 2. Request header Mcp-Protocol-Version overrides per-request
            _, resp_hdrs, call_new = harness.post_jsonrpc(
                "tools/call",
                params={"name": "greet", "arguments": {}},
                extra_headers={
                    "Mcp-Session-Id": session_id,
                    "Mcp-Protocol-Version": "2025-06-18",
                },
            )
            self.assertEqual(call_new["result"]["structuredContent"], {"msg": "hi"})
            proto_hdr = next(
                (v for k, v in resp_hdrs.items() if k.lower() == "mcp-protocol-version"),
                None,
            )
            self.assertEqual(proto_hdr, "2025-06-18")

    def test_http_unsupported_protocol_version_falls_back_only_at_initialize(self):
        srv = McpServer("supported-protocols")
        with McpHttpTestServer(srv) as harness:
            status, headers, body = harness.post_jsonrpc(
                "initialize",
                params={
                    "protocolVersion": "2099-12-31",
                    "capabilities": {},
                    "clientInfo": {"name": "test", "version": "1.0"},
                },
            )
            self.assertEqual(status, 200)
            self.assertEqual(body["result"]["protocolVersion"], "2025-06-18")
            headers = {key.lower(): value for key, value in headers.items()}
            self.assertEqual(headers["mcp-protocol-version"], "2025-06-18")

            status, rejected_headers, _ = harness.post_jsonrpc(
                "ping",
                extra_headers={
                    "Mcp-Session-Id": headers["mcp-session-id"],
                    "Mcp-Protocol-Version": "2099-12-31",
                },
            )
            self.assertEqual(status, 400)
            self.assertNotIn("mcp-protocol-version", {key.lower() for key in rejected_headers})

    def test_initialize_cannot_store_protocol_metadata_for_evicted_session(self):
        srv = McpServer("protocol-session-limit")
        srv.http_session_max_count = 1
        srv.register_http_session("first")
        srv.register_http_session("second")
        srv.set_http_session_protocol("first", "2025-06-18")
        self.assertIsNone(srv.get_http_session_protocol("first"))


class LiteralSchemaValidationAndDescriptionsTests(unittest.TestCase):
    def test_literal_schema_and_runtime_validation(self):
        srv = McpServer("literal-test")

        @srv.tool
        def set_mode(
            mode: Literal["fast", "slow"],
            level: Literal[1, 2, 3] = 1,
            mixed: Literal["auto", 0, None] = None,
        ) -> str:
            """Set mode."""
            return f"{mode}:{level}:{mixed}"

        tools = call_rpc(srv, "tools/list")["tools"]
        schema = next(t for t in tools if t["name"] == "set_mode")["inputSchema"]
        props = schema["properties"]

        self.assertEqual(props["mode"], {"type": "string", "enum": ["fast", "slow"]})
        self.assertEqual(props["level"]["type"], "integer")
        self.assertEqual(props["level"]["enum"], [1, 2, 3])
        self.assertEqual(props["mixed"]["enum"], ["auto", 0, None])
        self.assertNotIn("type", props["mixed"])
        Draft202012Validator.check_schema(schema)

        # Valid call
        ok = srv.registry.dispatch({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "set_mode", "arguments": {"mode": "fast", "level": 2, "mixed": None}},
        })
        self.assertEqual(ok["result"]["structuredContent"]["result"], "fast:2:None")

        # Invalid string literal -> -32602
        bad_str = srv.registry.dispatch({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "set_mode", "arguments": {"mode": "turbo"}},
        })
        self.assertEqual(bad_str["error"]["code"], -32602)

        # bool True must NOT match Literal[1, 2, 3] -> -32602
        bad_bool = srv.registry.dispatch({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "set_mode", "arguments": {"mode": "fast", "level": True}},
        })
        self.assertEqual(bad_bool["error"]["code"], -32602)

        # Invalid mixed literal -> -32602
        bad_mixed = srv.registry.dispatch({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "set_mode", "arguments": {"mode": "fast", "mixed": False}},
        })
        self.assertEqual(bad_mixed["error"]["code"], -32602)

    def test_four_typed_dicts_expose_non_empty_field_descriptions_in_tools_list(self):
        with _mocked_ida_env():
            ida_mcp = importlib.import_module("ida_pro_mcp.ida_mcp")
            srv = ida_mcp.MCP_SERVER
            tools = {t["name"]: t for t in srv._mcp_tools_list()["tools"]}

            def check_object_fields(tool_name: str, obj_schema: dict, expected_fields: set[str]):
                props = obj_schema.get("properties", {})
                self.assertTrue(
                    expected_fields.issubset(props.keys()),
                    f"{tool_name}: missing fields {expected_fields - set(props.keys())}",
                )
                for field in expected_fields:
                    desc = props[field].get("description", "")
                    self.assertTrue(
                        isinstance(desc, str) and desc.strip(),
                        f"{tool_name}.{field} missing description",
                    )

            # DiffBeforeAfterActionArgs on diff_before_after
            dba_props = tools["diff_before_after"]["inputSchema"]["properties"]["action_args"]
            check_object_fields("diff_before_after", dba_props, {"name", "type", "comment"})

            # ForceRecompileOp on force_recompile (Union[list[ForceRecompileOp], ForceRecompileOp, None])
            fr_anyof = tools["force_recompile"]["inputSchema"]["properties"]["items"]["anyOf"]
            fr_obj = next(s for s in fr_anyof if s.get("type") == "object")
            check_object_fields("force_recompile", fr_obj, {"addr"})

            # SetOpTypeOp on set_op_type
            sot_anyof = tools["set_op_type"]["inputSchema"]["properties"]["items"]["anyOf"]
            sot_obj = next(s for s in sot_anyof if s.get("type") == "object")
            check_object_fields(
                "set_op_type",
                sot_obj,
                {"addr", "op_n", "kind", "struct", "delta", "target_addr"},
            )

            # MakeDataOp on make_data
            md_anyof = tools["make_data"]["inputSchema"]["properties"]["items"]["anyOf"]
            md_obj = next(s for s in md_anyof if s.get("type") == "object")
            check_object_fields(
                "make_data",
                md_obj,
                {"addr", "type", "name", "delete_existing"},
            )


class SupervisorParamsValidationTests(unittest.TestCase):
    def test_handle_tools_call_rejects_non_dict_params_and_invalid_database_with_32602(self):
        sup = supmod.IdalibSupervisor(supmod.McpServer("sup-params"))
        old_sup = supmod.supervisor
        supmod.supervisor = sup
        try:
            # List, int, str, None params -> -32602 without AttributeError
            for bad_params in (["decompile"], 42, "decompile", None):
                resp = supmod._handle_tools_call({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": bad_params,
                })
                self.assertIsNotNone(resp)
                self.assertIn("error", resp)
                self.assertEqual(resp["error"]["code"], -32602)

            # Non-dict arguments -> -32602
            resp = supmod._handle_tools_call({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "decompile", "arguments": ["bad"]},
            })
            self.assertEqual(resp["error"]["code"], -32602)

            # Missing / empty / non-string database -> -32602
            for bad_args in ({}, {"database": ""}, {"database": 123}):
                resp = supmod._handle_tools_call({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "decompile", "arguments": bad_args},
                })
                self.assertIn("error", resp)
                self.assertEqual(resp["error"]["code"], -32602)

            # Notification (no id) returns None on invalid params
            notif = supmod._handle_tools_call({
                "jsonrpc": "2.0",
                "method": "tools/call",
                "params": ["bad"],
            })
            self.assertIsNone(notif)
        finally:
            supmod.supervisor = old_sup


class ProtocolAndComplianceHardeningTests(unittest.TestCase):
    def test_call_worker_tool_isolates_internal_protocol_and_parses_fallback_and_cleans_up_on_close(
        self,
    ):
        sup = supmod.IdalibSupervisor(supmod.McpServer("sup-proto"))
        captured_headers: list[dict[str, str]] = []

        class _FakeResponse:
            status = 200
            reason = "OK"
            will_close = False

            def __init__(self, body: bytes):
                self._body = body

            def read(self) -> bytes:
                return self._body

        class _FakeConn:
            def __init__(self, body: bytes):
                self._body = body

            def connect(self):
                pass

            def request(self, _method, _path, _body, headers):
                captured_headers.append(dict(headers))

            def getresponse(self):
                return _FakeResponse(self._body)

            def close(self):
                pass

        worker = supmod.WorkerSession(
            session_id="sess1",
            input_path="/tmp/fake.bin",
            filename="fake.bin",
            host="127.0.0.1",
            port=19999,
            backend="worker",
            owned=True,
        )

        # 1. Under legacy client protocols (2024-11-05, 2025-03-26), call_worker_tool
        #    must send the internal structured protocol version (2025-06-18), while
        #    restoring the client's protocol version for normal forwarded RPCs.
        for legacy_proto in ("2024-11-05", "2025-03-26"):
            captured_headers.clear()
            sup.mcp._protocol_version.data = legacy_proto
            try:
                self.assertEqual(
                    sup._worker_request_headers()["Mcp-Protocol-Version"],
                    legacy_proto,
                )
                structured_reply = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "content": [{"type": "text", "text": "summary"}],
                            "structuredContent": {"ok": True, "status": "ready"},
                            "isError": False,
                        },
                    }
                ).encode("utf-8")
                with mock.patch.object(
                    sup,
                    "_acquire_worker_conn",
                    return_value=(_FakeConn(structured_reply), False),
                ):
                    res = sup.call_worker_tool(worker, "idb_status")
                self.assertEqual(res, {"ok": True, "status": "ready"})
                self.assertEqual(len(captured_headers), 1)
                self.assertEqual(
                    captured_headers[0]["Mcp-Protocol-Version"], "2025-06-18"
                )
                # Restored after call_worker_tool returns
                self.assertEqual(
                    sup._worker_request_headers()["Mcp-Protocol-Version"],
                    legacy_proto,
                )
            finally:
                delattr(sup.mcp._protocol_version, "data")

        # 2. Fallback parser decodes JSON from content[0]["text"] when structuredContent is absent
        legacy_reply = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps({"ok": True, "saved_path": "/tmp/a.i64"}),
                    }
                ],
                "isError": False,
            },
        }
        with mock.patch.object(sup, "_worker_rpc", return_value=legacy_reply):
            parsed = sup.call_worker_tool(worker, "idb_save")
        self.assertEqual(parsed, {"ok": True, "saved_path": "/tmp/a.i64"})

        # 3. close_session under legacy client protocol saves and cleans up partial DB files
        with tempfile.TemporaryDirectory() as tmpdir:
            bin_path = pathlib.Path(tmpdir) / "sample.bin"
            bin_path.write_bytes(b"\x7fELF")
            partial_files = [
                pathlib.Path(str(bin_path) + ext)
                for ext in supmod.PARTIAL_DATABASE_EXTENSIONS
            ]
            for pf in partial_files:
                pf.write_bytes(b"partial")

            sess = supmod.WorkerSession(
                session_id="legacy-close",
                input_path=str(bin_path),
                filename="sample.bin",
                host="127.0.0.1",
                port=19998,
                backend="worker",
                owned=True,
            )
            sup.sessions[sess.session_id] = sess
            sup.mcp._protocol_version.data = "2024-11-05"
            try:
                with (
                    mock.patch.object(sup, "_session_is_reachable", return_value=True),
                    mock.patch.object(sup, "_terminate_worker"),
                    mock.patch.object(
                        sup,
                        "_worker_rpc",
                        return_value={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": {
                                "content": [
                                    {"type": "text", "text": json.dumps({"ok": True})}
                                ],
                                "isError": False,
                            },
                        },
                    ),
                ):
                    info = sup.close_session(sess.session_id, save=True)
            finally:
                delattr(sup.mcp._protocol_version, "data")

            self.assertTrue(info["success"])
            self.assertTrue(info["saved"])
            for pf in partial_files:
                self.assertFalse(pf.exists(), f"Partial DB file was not cleaned up: {pf}")

    def test_sse_connection_80_concurrent_32kib_writes_produce_zero_corrupted_frames(self):
        zeromcp_mcp = importlib.import_module(McpServer.__module__)
        sse_cls = zeromcp_mcp._McpSseConnection

        class _ChunkingBuffer:
            """Splits writes into 1 KiB chunks with thread yields to expose missing locks."""

            def __init__(self):
                self.chunks: list[bytes] = []

            def write(self, data: bytes) -> int:
                for off in range(0, len(data), 1024):
                    self.chunks.append(data[off : off + 1024])
                    time.sleep(0)
                return len(data)

            def flush(self) -> None:
                pass

            def getvalue(self) -> bytes:
                return b"".join(self.chunks)

        buf = _ChunkingBuffer()
        conn = sse_cls(buf)
        self.assertTrue(hasattr(conn, "_write_lock"))

        num_writers = 80
        payload_size = 32 * 1024
        barrier = threading.Barrier(num_writers)
        results: list[bool] = [False] * num_writers

        def _writer(idx: int) -> None:
            barrier.wait()
            pad = f"{idx:04d}" * (payload_size // 4)
            results[idx] = conn.send_event("message", {"id": idx, "pad": pad})

        threads = [
            threading.Thread(target=_writer, args=(i,)) for i in range(num_writers)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)

        self.assertTrue(all(results))
        raw = buf.getvalue().decode("utf-8")
        frames = [f for f in raw.split("\n\n") if f]
        self.assertEqual(len(frames), num_writers)

        seen_ids: set[int] = set()
        for frame in frames:
            lines = frame.split("\n")
            self.assertEqual(len(lines), 2, "Interleaved/corrupted SSE frame detected")
            self.assertEqual(lines[0], "event: message")
            self.assertTrue(lines[1].startswith("data: "))
            obj = json.loads(lines[1][len("data: ") :])
            idx = obj["id"]
            seen_ids.add(idx)
            self.assertEqual(len(obj["pad"]), payload_size)
            self.assertTrue(obj["pad"].startswith(f"{idx:04d}"))
            self.assertTrue(obj["pad"].endswith(f"{idx:04d}"))

        self.assertEqual(seen_ids, set(range(num_writers)))

        # close() acquires _write_lock and prevents further writes
        conn.close()
        self.assertFalse(conn.alive)
        self.assertFalse(conn.send_event("message", {"after": "close"}))

    def test_list_methods_accept_cursor_null_and_notifications_accept_meta(self):
        srv = McpServer("cursor-meta-test")

        @srv.tool
        def echo(text: str) -> str:
            """Echo text."""
            return text

        @srv.resource("test://static")
        def static_res() -> dict:
            """Static resource."""
            return {"ok": True}

        @srv.resource("test://item/{item_id}")
        def tmpl_res(item_id: str) -> dict:
            """Template resource."""
            return {"id": item_id}

        @srv.prompt
        def greet(name: str) -> str:
            """Greet prompt."""
            return f"hi {name}"

        for method, expected_key in (
            ("tools/list", "tools"),
            ("resources/list", "resources"),
            ("resources/templates/list", "resourceTemplates"),
            ("prompts/list", "prompts"),
        ):
            for params in (
                {"cursor": None},
                {"cursor": "next-page"},
                {"cursor": None, "_meta": {"progressToken": "tok-1"}},
            ):
                with self.subTest(method=method, params=params):
                    resp = srv.registry.dispatch(
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": method,
                            "params": params,
                        }
                    )
                    self.assertIsNotNone(resp)
                    self.assertIn("result", resp, f"{method} failed for {params}: {resp}")
                    self.assertIn(expected_key, resp["result"])

        # notifications/initialized with _meta
        init_resp = srv.registry.dispatch(
            {
                "jsonrpc": "2.0",
                "method": "notifications/initialized",
                "params": {"_meta": {"client": "test"}},
            }
        )
        self.assertIsNone(init_resp)

        # notifications/cancelled with _meta actually cancels a registered request
        jrpc_mod = importlib.import_module(
            srv.__class__.__module__.rsplit(".", 1)[0] + ".jsonrpc"
        )
        req_id = "cancel-meta-req-42"
        cancel_event = jrpc_mod.register_pending_request(req_id)
        try:
            cancel_resp = srv.registry.dispatch(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": {
                        "requestId": req_id,
                        "reason": "timeout",
                        "_meta": {"traceId": "abc"},
                    },
                }
            )
            self.assertIsNone(cancel_resp)
            self.assertTrue(cancel_event.is_set())
        finally:
            jrpc_mod.unregister_pending_request(req_id)

    def test_py_exec_file_and_analyze_function_error_flags_and_stdout_cap(self):
        with _mocked_ida_env() as stubs:
            stubs["idaapi"].get_func = lambda _ea: None
            stubs["idaapi"].BADADDR = 0xFFFFFFFFFFFFFFFF
            stubs["idaapi"].get_name_ea = lambda _from, _name: 0xFFFFFFFFFFFFFFFF
            stubs["ida_funcs"].get_func = lambda _ea: None

            ida_mcp = importlib.import_module("ida_pro_mcp.ida_mcp")
            srv = ida_mcp.MCP_SERVER

            def call_tool(name: str, arguments: dict) -> dict:
                resp = srv.registry.dispatch(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": name, "arguments": arguments},
                    }
                )
                self.assertIsNotNone(resp)
                self.assertIn("result", resp, f"Expected tool result for {name}, got {resp}")
                return resp["result"]

            # 1. py_exec_file: missing file -> isError: true
            missing = call_tool(
                "py_exec_file", {"file_path": "/nonexistent/path/definitely_missing.py"}
            )
            self.assertTrue(missing["isError"])
            missing_body = json.loads(missing["content"][0]["text"])
            self.assertIn("File not found", missing_body["stderr"])

            with tempfile.TemporaryDirectory() as tmpdir:
                # 2. py_exec_file: single-globals semantics + stdout/result cap
                ok_script = pathlib.Path(tmpdir) / "ok_script.py"
                ok_script.write_text(
                    "def helper(x):\n"
                    "    return x * 2\n"
                    "print('A' * 500)\n"
                    "vals = [helper(i) for i in range(3)]\n"
                    "result = 'R' * 500 + ':' + str(vals)\n",
                    encoding="utf-8",
                )
                with mock.patch.dict(
                    os.environ, {"IDA_MCP_MAX_PY_OUTPUT_CHARS": "120"}
                ):
                    ok_res = call_tool("py_exec_file", {"file_path": str(ok_script)})
                self.assertFalse(ok_res["isError"])
                sc = ok_res["structuredContent"]
                self.assertIn("[output truncated at 120 chars]", sc["stdout"])
                self.assertLessEqual(len(sc["stdout"]), 180)
                self.assertIn("[truncated at 120 chars]", sc["result"])
                self.assertLessEqual(len(sc["result"]), 180)

                # 3. py_exec_file: exception -> isError: true with bounded stdout & stderr
                err_script = pathlib.Path(tmpdir) / "err_script.py"
                err_script.write_text(
                    "print('B' * 500)\n"
                    "raise RuntimeError('boom_' + 'Z' * 500)\n",
                    encoding="utf-8",
                )
                with mock.patch.dict(
                    os.environ, {"IDA_MCP_MAX_PY_OUTPUT_CHARS": "120"}
                ):
                    err_res = call_tool("py_exec_file", {"file_path": str(err_script)})
                self.assertTrue(err_res["isError"])
                err_body = json.loads(err_res["content"][0]["text"])
                self.assertIn("[output truncated at 120 chars]", err_body["stdout"])
                self.assertIn("[truncated at 120 chars]", err_body["stderr"])

            # 4. analyze_function: valid address with no function -> isError: true
            no_func = call_tool("analyze_function", {"addr": "0x401000"})
            self.assertTrue(no_func["isError"])
            no_func_body = json.loads(no_func["content"][0]["text"])
            self.assertEqual(no_func_body["addr"], "0x401000")
            self.assertIn("No function", no_func_body["error"])

            # 5. analyze_function: internal exception -> isError: true
            def _boom(_ea):
                raise RuntimeError("internal db failure")

            stubs["idaapi"].get_func = _boom
            boom_res = call_tool("analyze_function", {"addr": "0x401000"})
            self.assertTrue(boom_res["isError"])
            boom_body = json.loads(boom_res["content"][0]["text"])
            self.assertIn("internal db failure", boom_body["error"])

    def test_4000_key_dict_truncation_stays_within_preview_and_envelope_limits(self):
        rpc, srv = _make_truncated_server()

        wide_payload = {f"key_{i:04d}": f"val_{i}_" + ("x" * 20) for i in range(4000)}
        giant_key_payload = {
            f"k_{i:04d}_" + ("y" * 6000): "v" for i in range(4000)
        }

        @srv.tool
        def wide_dict() -> dict:
            """Return a 4,000-key dict."""
            return wide_payload

        @srv.tool
        def giant_key_dict() -> dict:
            """Return a 4,000-key dict with 6 KB keys (forces fallback tier)."""
            return giant_key_payload

        for tool_name, expected_cached in (
            ("wide_dict", wide_payload),
            ("giant_key_dict", giant_key_payload),
        ):
            for proto in ("2025-06-18", "2024-11-05"):
                with self.subTest(tool=tool_name, proto=proto):
                    srv._protocol_version.data = proto
                    try:
                        result = call_rpc(
                            srv, "tools/call", name=tool_name, arguments={}
                        )
                    finally:
                        delattr(srv._protocol_version, "data")

                    assert_schema(result, CALL_TOOL_RESULT_SCHEMA)
                    self.assertFalse(result["isError"])
                    self.assertIn("_meta", result)
                    meta = result["_meta"]["ida_mcp"]
                    self.assertTrue(meta["output_truncated"])
                    self.assertEqual(
                        rpc.get_cached_output(meta["output_id"]), expected_cached
                    )

                    envelope_len = len(json.dumps(result))
                    self.assertLessEqual(envelope_len, rpc.OUTPUT_LIMIT_MAX_CHARS)

                    if proto == "2025-06-18":
                        preview = result["structuredContent"]
                        self.assertIsInstance(preview, dict)
                        self.assertNotIn("_truncated", preview)
                        self.assertLessEqual(
                            len(json.dumps(preview)),
                            rpc.OUTPUT_LIMIT_PREVIEW_MAX_CHARS,
                        )
                    else:
                        preview_text = result["content"][0]["text"]
                        self.assertLessEqual(
                            len(preview_text), rpc.OUTPUT_LIMIT_PREVIEW_MAX_CHARS
                        )
                        parsed_preview = json.loads(preview_text)
                        self.assertIsInstance(parsed_preview, dict)
                        self.assertNotIn("_truncated", parsed_preview)

    def test_search_structs_offset_and_count_pagination(self):
        with _mocked_ida_env() as stubs:
            # 150 matching UDTs interleaved with non-matching and non-UDT ordinals
            ordinals: dict[int, tuple[str, bool, int]] = {}
            ord_idx = 1
            for i in range(150):
                ordinals[ord_idx] = (f"noise_{i}", True, 8)
                ord_idx += 1
                if i % 10 == 0:
                    # Matching name but NOT a UDT (e.g. typedef/enum) — must not consume offset
                    ordinals[ord_idx] = (f"target_typedef_{i}", False, 4)
                    ord_idx += 1
                ordinals[ord_idx] = (f"target_struct_{i:03d}", True, 16 + i)
                ord_idx += 1

            alloc_count = 0

            class _FakeUdtData:
                def __init__(self):
                    self._size = 2
                    self.is_union = False

                def size(self):
                    return self._size

            class _FakeTinfo:
                def __init__(self):
                    nonlocal alloc_count
                    alloc_count += 1
                    self._ord = None

                def get_numbered_type(self, _til, ordinal):
                    if ordinal in ordinals:
                        self._ord = ordinal
                        return True
                    return False

                def is_udt(self):
                    return self._ord is not None and ordinals[self._ord][1]

                def get_udt_details(self, udt_data):
                    udt_data._size = 3
                    udt_data.is_union = False
                    return True

                def get_size(self):
                    return ordinals[self._ord][2]

            stubs["ida_typeinf"].get_idati = lambda: object()
            stubs["ida_typeinf"].get_ordinal_limit = lambda *_args: len(ordinals) + 1
            stubs["ida_typeinf"].get_numbered_type_name = (
                lambda _til, o: ordinals[o][0] if o in ordinals else None
            )
            stubs["ida_typeinf"].tinfo_t = _FakeTinfo
            stubs["ida_typeinf"].udt_type_data_t = _FakeUdtData

            api_types = importlib.import_module("ida_pro_mcp.ida_mcp.api_types")

            # 1. Backward-compatible single-arg call defaults to offset=0, count=100
            alloc_count = 0
            default_page = api_types.search_structs.__wrapped__("target_")
            self.assertEqual(len(default_page), 100)
            self.assertEqual(default_page[0]["name"], "target_struct_000")
            self.assertEqual(default_page[-1]["name"], "target_struct_099")
            # Stopped early without hydrating ordinals 100..149
            self.assertLess(alloc_count, 120)

            # 2. Explicit offset/count skips non-UDT matches accurately
            alloc_count = 0
            mid_page = api_types.search_structs.__wrapped__(
                "target_", offset=10, count=5
            )
            self.assertEqual(
                [s["name"] for s in mid_page],
                [f"target_struct_{i:03d}" for i in range(10, 15)],
            )
            # Only hydrated up to the 15th UDT + 2 non-UDT matches
            self.assertLessEqual(alloc_count, 20)

            # 3. Tail page past end returns remaining items
            tail_page = api_types.search_structs.__wrapped__(
                "target_", offset=145, count=20
            )
            self.assertEqual(
                [s["name"] for s in tail_page],
                [f"target_struct_{i:03d}" for i in range(145, 150)],
            )

            # 4. Negative offset clamps to 0
            clamped = api_types.search_structs.__wrapped__(
                "target_", offset=-5, count=3
            )
            self.assertEqual(
                [s["name"] for s in clamped],
                ["target_struct_000", "target_struct_001", "target_struct_002"],
            )


if __name__ == "__main__":
    unittest.main()
