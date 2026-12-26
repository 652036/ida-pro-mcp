"""Tests for consolidated transport, caching, watchdog, and payload hardening."""

import http.client
import importlib
import json
import os
import pathlib
import sys
import threading
import time
import unittest
from typing import TypedDict
from unittest.mock import patch

from jsonschema import Draft202012Validator

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from _mcp_spec_support import (
    CALL_TOOL_RESULT_SCHEMA,
    McpServer,
    assert_schema,
    call_rpc,
    load_ida_rpc_module,
)
from test_perf_and_fixes import _mocked_ida_env
from ida_pro_mcp import idalib_supervisor as supmod
from ida_pro_mcp import server as server_mod

_zeromcp_jsonrpc = importlib.import_module(
    McpServer.__module__.rsplit(".", 1)[0] + ".jsonrpc"
)
RequestCancelledError = _zeromcp_jsonrpc.RequestCancelledError
get_current_cancel_event = _zeromcp_jsonrpc.get_current_cancel_event


class StdioNonBlockingConcurrencyTests(unittest.TestCase):
    def test_ping_tools_list_and_cancel_unblocked_during_slow_tool(self):
        srv = McpServer("stdio-concurrency")
        tool_started = threading.Event()
        tool_cancelled = threading.Event()

        @srv.tool
        def slow_op() -> dict:
            """Blocks until cancelled."""
            tool_started.set()
            ev = get_current_cancel_event()
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if ev is not None and ev.is_set():
                    tool_cancelled.set()
                    raise RequestCancelledError("cancelled by test")
                time.sleep(0.005)
            return {"done": True}

        in_r, in_w = os.pipe()
        out_r, out_w = os.pipe()
        stdin_file = os.fdopen(in_r, "rb", buffering=0)
        stdout_file = os.fdopen(out_w, "wb", buffering=0)
        client_in = os.fdopen(in_w, "wb", buffering=0)
        client_out = os.fdopen(out_r, "rb", buffering=0)

        server_thread = threading.Thread(
            target=srv.stdio,
            args=(stdin_file, stdout_file),
            daemon=True,
        )
        server_thread.start()

        def send(obj: dict) -> None:
            client_in.write(json.dumps(obj).encode("utf-8") + b"\n")
            client_in.flush()

        def recv() -> dict:
            line = client_out.readline()
            self.assertTrue(line, "Unexpected EOF from stdio server")
            return json.loads(line.decode("utf-8"))

        try:
            # Start slow tool call
            send({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "slow_op", "arguments": {}},
            })
            self.assertTrue(tool_started.wait(timeout=2.0))

            # ping must complete quickly (< 50ms) while slow_op is in flight
            t0 = time.perf_counter()
            send({"jsonrpc": "2.0", "id": 2, "method": "ping"})
            ping_resp = recv()
            ping_ms = (time.perf_counter() - t0) * 1000
            self.assertEqual(ping_resp["id"], 2)
            self.assertEqual(ping_resp["result"], {})
            self.assertLess(ping_ms, 50.0, f"ping took {ping_ms:.1f}ms")

            # tools/list must also complete quickly (< 50ms)
            t0 = time.perf_counter()
            send({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
            list_resp = recv()
            list_ms = (time.perf_counter() - t0) * 1000
            self.assertEqual(list_resp["id"], 3)
            self.assertIn("tools", list_resp["result"])
            self.assertLess(list_ms, 50.0, f"tools/list took {list_ms:.1f}ms")

            # notifications/cancelled must reach slow_op immediately
            t0 = time.perf_counter()
            send({
                "jsonrpc": "2.0",
                "method": "notifications/cancelled",
                "params": {"requestId": 1, "reason": "user cancelled"},
            })
            self.assertTrue(tool_cancelled.wait(timeout=1.0))
            cancel_resp = recv()
            cancel_ms = (time.perf_counter() - t0) * 1000
            self.assertEqual(cancel_resp["id"], 1)
            self.assertTrue(cancel_resp["result"]["isError"])
            self.assertIn("cancelled by test", cancel_resp["result"]["content"][0]["text"])
            self.assertLess(cancel_ms, 200.0)
        finally:
            client_in.close()
            server_thread.join(timeout=2.0)
            client_out.close()
            stdin_file.close()
            stdout_file.close()


class ToolSchemaCachingTests(unittest.TestCase):
    def test_tools_list_caches_schemas_and_invalidates_on_reregister(self):
        srv = McpServer("cache-test", extensions={"dbg": {"dbg_tool"}})
        generate_calls = 0
        orig_gen = srv._generate_tool_schema

        def counting_gen(func_name, func):
            nonlocal generate_calls
            generate_calls += 1
            return orig_gen(func_name, func)

        srv._generate_tool_schema = counting_gen  # type: ignore[method-assign]

        @srv.tool
        def alpha(x: int) -> int:
            """Alpha v1."""
            return x

        @srv.tool
        def dbg_tool(x: int) -> int:
            """Dbg tool."""
            return x

        # First call generates alpha only (dbg is disabled)
        res1 = srv._mcp_tools_list()
        self.assertEqual([t["name"] for t in res1["tools"]], ["alpha"])
        self.assertEqual(generate_calls, 1)

        # Repeated calls hit cache
        for _ in range(10):
            srv._mcp_tools_list()
        self.assertEqual(generate_calls, 1)

        # Enabling dbg generates dbg_tool once and reuses alpha from cache
        srv._enabled_extensions.data = {"dbg"}
        res2 = srv._mcp_tools_list()
        self.assertEqual({t["name"] for t in res2["tools"]}, {"alpha", "dbg_tool"})
        self.assertEqual(generate_calls, 2)

        # Re-registering alpha invalidates its cached schema
        @srv.tool
        def alpha(x: str) -> str:  # noqa: F811
            """Alpha v2."""
            return x

        res3 = srv._mcp_tools_list()
        alpha_schema = next(t for t in res3["tools"] if t["name"] == "alpha")
        self.assertEqual(alpha_schema["description"], "Alpha v2.")
        self.assertEqual(alpha_schema["inputSchema"]["properties"]["x"]["type"], "string")
        self.assertEqual(generate_calls, 3)


class IdasyncWatchdogTests(unittest.TestCase):
    def test_shared_watchdog_avoids_timer_spawning_and_fires_on_timeout(self):
        with _mocked_ida_env() as stubs:
            cancelled_called = threading.Event()
            stubs["ida_kernwin"].set_cancelled = lambda: cancelled_called.set()

            sync = importlib.import_module("ida_pro_mcp.ida_mcp.sync")

            @sync.idasync
            def fast_fn() -> int:
                return 42

            # Warmup watchdog thread
            self.assertEqual(fast_fn(), 42)
            threads_before = threading.active_count()
            t0 = time.perf_counter()
            for _ in range(200):
                self.assertEqual(fast_fn(), 42)
            avg_ms = (time.perf_counter() - t0) * 1000 / 200
            threads_after = threading.active_count()

            self.assertLessEqual(threads_after, threads_before + 1)
            self.assertLess(avg_ms, 1.0, f"@idasync avg latency {avg_ms:.3f}ms too high")

            # Timeout still fires native set_cancelled via shared watchdog
            @sync.idasync
            @sync.tool_timeout(0.05)
            def slow_fn() -> str:
                cancelled_called.wait(timeout=1.0)
                return "partial"

            self.assertEqual(slow_fn(), "partial")
            self.assertTrue(cancelled_called.is_set())


class ProxyKeepAliveAndTimeoutTests(unittest.TestCase):
    def setUp(self):
        server_mod._http_pool.close_all()
        self._old_host = server_mod.IDA_HOST
        self._old_port = server_mod.IDA_PORT
        server_mod.IDA_HOST = "127.0.0.1"
        server_mod.IDA_PORT = 13337

    def tearDown(self):
        server_mod._http_pool.close_all()
        server_mod.IDA_HOST = self._old_host
        server_mod.IDA_PORT = self._old_port

    def test_default_proxy_timeout_aligned_above_60s(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("IDA_MCP_PROXY_TIMEOUT_SEC", None)
            self.assertGreaterEqual(server_mod._get_proxy_timeout_seconds(), 120.0)
        with patch.dict(os.environ, {"IDA_MCP_PROXY_TIMEOUT_SEC": "240"}):
            self.assertEqual(server_mod._get_proxy_timeout_seconds(), 240.0)

    def test_keep_alive_connection_reuse_and_stale_reconnect(self):
        class _FakeResp:
            status = 200
            reason = "OK"
            will_close = False

            def read(self):
                return b'{"jsonrpc":"2.0","result":{"ok":true},"id":1}'

        class _PoolConn:
            instances = []
            fail_second_request = False

            def __init__(self, host, port, timeout=None):
                self.host = host
                self.port = port
                self.timeout = timeout
                self.calls = 0
                self.closed = False
                type(self).instances.append(self)

            def request(self, method, path, body, headers):
                self.calls += 1
                if type(self).fail_second_request and self.calls == 2:
                    type(self).fail_second_request = False
                    raise http.client.RemoteDisconnected("stale keep-alive")

            def getresponse(self):
                return _FakeResp()

            def close(self):
                self.closed = True

        with patch("ida_pro_mcp.server.http.client.HTTPConnection", _PoolConn):
            # Two consecutive calls reuse the same pooled connection
            r1 = server_mod._proxy_to_ida({"jsonrpc": "2.0", "id": 1, "method": "ping"})
            r2 = server_mod._proxy_to_ida({"jsonrpc": "2.0", "id": 2, "method": "ping"})
            self.assertEqual(r1["result"], {"ok": True})
            self.assertEqual(r2["result"], {"ok": True})
            self.assertEqual(len(_PoolConn.instances), 1)
            self.assertEqual(_PoolConn.instances[0].calls, 2)

            # Stale pooled socket triggers transparent one-shot reconnect
            _PoolConn.instances[0].calls = 1
            _PoolConn.fail_second_request = True
            r3 = server_mod._proxy_to_ida({"jsonrpc": "2.0", "id": 3, "method": "ping"})
            self.assertEqual(r3["result"], {"ok": True})
            self.assertEqual(len(_PoolConn.instances), 2)
            self.assertTrue(_PoolConn.instances[0].closed)


class SupervisorCachingAndPoolingTests(unittest.TestCase):
    def test_supervisor_reuses_http_connection_and_caches_health(self):
        class _FakeProc:
            pid = 999
            def poll(self):
                return None

        class _FakeResp:
            status = 200
            reason = "OK"
            will_close = False
            def read(self):
                return b'{"jsonrpc":"2.0","result":{"ok":true},"id":1}'

        class _PoolConn:
            instances = []
            def __init__(self, host, port, timeout=None):
                self.host = host
                self.port = port
                self.timeout = timeout
                self.calls = 0
                type(self).instances.append(self)
            def request(self, method, path, body, headers):
                self.calls += 1
            def getresponse(self):
                return _FakeResp()
            def close(self):
                pass

        sup = supmod.IdalibSupervisor(supmod.McpServer("sup-test"))
        worker = supmod.WorkerSession(
            session_id="s1",
            input_path="/tmp/a.bin",
            filename="a.bin",
            host="127.0.0.1",
            port=12345,
            process=_FakeProc(),
        )
        sup.sessions["s1"] = worker

        probe_calls = 0
        def counting_probe(session, **kwargs):
            nonlocal probe_calls
            probe_calls += 1
            session.last_healthy_at = time.monotonic()
            return {"state": "ok", "reachable": True}

        sup._probe_session_health = counting_probe  # type: ignore[method-assign]

        with patch("ida_pro_mcp.idalib_supervisor.http.client.HTTPConnection", _PoolConn):
            # First resolve probes once; subsequent resolves within TTL skip probe
            sup.resolve_session("s1")
            sup.resolve_session("s1")
            self.assertEqual(probe_calls, 1)

            # Two RPC calls reuse the same pooled connection
            sup._worker_rpc(worker, {"jsonrpc": "2.0", "id": 1, "method": "ping"})
            sup._worker_rpc(worker, {"jsonrpc": "2.0", "id": 2, "method": "ping"})
            self.assertEqual(len(_PoolConn.instances), 1)
            self.assertEqual(_PoolConn.instances[0].calls, 2)

    def test_list_sessions_does_not_call_redundant_probe_instance(self):
        sup = supmod.IdalibSupervisor(supmod.McpServer("sup-test"))
        probe_calls = 0

        def fail_if_probed(*args, **kwargs):
            nonlocal probe_calls
            probe_calls += 1
            return True

        old_discover = supmod._discovery.discover_instances
        old_probe = supmod._discovery.probe_instance
        supmod._discovery.discover_instances = lambda: [
            {
                "host": "127.0.0.1",
                "port": 13337,
                "pid": os.getpid(),
                "idb_path": "/tmp/foo.i64",
                "started_at": "2026-01-01T00:00:00Z",
                "backend": "gui",
            }
        ]
        supmod._discovery.probe_instance = fail_if_probed
        try:
            entries = sup.list_sessions()
        finally:
            supmod._discovery.discover_instances = old_discover
            supmod._discovery.probe_instance = old_probe

        self.assertEqual(probe_calls, 0)
        self.assertEqual(len(entries), 1)
        self.assertTrue(entries[0]["is_active"])


class PayloadDeduplicationTests(unittest.TestCase):
    def test_modern_protocol_deduplicates_payload_and_validates_schema(self):
        class _Payload(TypedDict):
            items: list[str]
            count: int

        srv = McpServer("dedup-test")

        @srv.tool
        def big_payload() -> _Payload:
            """Return a medium payload."""
            return {"items": [f"item_{i}" for i in range(50)], "count": 50}

        tools = call_rpc(srv, "tools/list")["tools"]
        tool = next(t for t in tools if t["name"] == "big_payload")

        # Modern protocol (2025-06-18): compact summary in content[0].text, full data in structuredContent
        result = call_rpc(srv, "tools/call", name="big_payload", arguments={})
        assert_schema(result, CALL_TOOL_RESULT_SCHEMA)
        Draft202012Validator(tool["outputSchema"]).validate(result["structuredContent"])
        full_json = json.dumps(result["structuredContent"], separators=(",", ":"))
        self.assertLess(len(result["content"][0]["text"]), len(full_json) // 2)
        self.assertNotIn("item_49", result["content"][0]["text"])

        # Legacy dual-payload env flag restores full JSON in content[0].text
        with patch.dict(os.environ, {"IDA_MCP_LEGACY_DUAL_PAYLOAD": "1"}):
            legacy = call_rpc(srv, "tools/call", name="big_payload", arguments={})
            self.assertEqual(legacy["content"][0]["text"], full_json)

        # Older protocol (2024-11-05): full JSON in content[0].text, structuredContent omitted
        srv._protocol_version.data = "2024-11-05"
        try:
            old_res = call_rpc(srv, "tools/call", name="big_payload", arguments={})
        finally:
            delattr(srv._protocol_version, "data")
        assert_schema(old_res, CALL_TOOL_RESULT_SCHEMA)
        self.assertNotIn("structuredContent", old_res)
        self.assertEqual(json.loads(old_res["content"][0]["text"]), {"items": [f"item_{i}" for i in range(50)], "count": 50})


class BoundedReadsAndOutputCacheTests(unittest.TestCase):
    def test_read_bytes_bss_safe_bulk_and_unloaded_zeroing(self):
        with _mocked_ida_env() as stubs:
            get_byte_calls = 0

            def fake_get_byte(ea):
                nonlocal get_byte_calls
                get_byte_calls += 1
                return 0xAA

            stubs["ida_bytes"].get_byte = fake_get_byte
            stubs["ida_bytes"].get_bytes = lambda ea, sz, *args: b"\x11\x22\x33\x44" if sz == 4 else None
            stubs["ida_bytes"].is_loaded = lambda ea: True

            utils = importlib.import_module("ida_pro_mcp.ida_mcp.utils")
            data = utils.read_bytes_bss_safe(0x1000, 4)
            self.assertEqual(data, b"\x11\x22\x33\x44")
            self.assertEqual(get_byte_calls, 0)

            # Partially loaded range zeroes unloaded bytes via GMB_READALL
            stubs["ida_bytes"].GMB_READALL = 1
            stubs["ida_bytes"].get_bytes = lambda ea, sz, *args: (
                b"\x11\xff\x33\xff" if args else None
            )
            stubs["ida_bytes"].is_loaded = lambda ea: (ea - 0x1000) in (0, 2)
            bss_data = utils.read_bytes_bss_safe(0x1000, 4)
            self.assertEqual(bss_data, b"\x11\x00\x33\x00")

    def test_memory_debug_export_paginate_and_python_caps(self):
        with _mocked_ida_env() as stubs:
            stubs["ida_bytes"].get_bytes = lambda ea, sz, *args: b"\x00" * sz
            stubs["ida_bytes"].is_loaded = lambda ea: True
            stubs["idaapi"].get_strlit_contents = lambda ea, length, strtype: b"A" * 500
            stubs["ida_idd"].get_dbg = lambda: object()
            stubs["ida_dbg"].is_debugger_on = lambda: True
            stubs["ida_dbg"].read_dbg_memory = lambda ea, sz: b"\x90" * sz
            stubs["idaapi"].is_debugger_on = lambda: True
            stubs["idaapi"].dbg_read_memory = lambda ea, sz: b"\x90" * sz

            api_memory = importlib.import_module("ida_pro_mcp.ida_mcp.api_memory")
            api_debug = importlib.import_module("ida_pro_mcp.ida_mcp.api_debug")
            api_analysis = importlib.import_module("ida_pro_mcp.ida_mcp.api_analysis")
            api_python = importlib.import_module("ida_pro_mcp.ida_mcp.api_python")
            utils = importlib.import_module("ida_pro_mcp.ida_mcp.utils")
            sync = importlib.import_module("ida_pro_mcp.ida_mcp.sync")

            with patch.dict(os.environ, {"IDA_MCP_MAX_READ_BYTES": "16"}):
                res = api_memory.get_bytes.__wrapped__({"addr": "0x1000", "size": 32})
                self.assertIn("exceeds maximum 16", res[0]["error"])

            with patch.dict(os.environ, {"IDA_MCP_MAX_STRING_BYTES": "32"}):
                sres = api_memory.get_string.__wrapped__("0x1000")
                self.assertIn("truncated to 32 bytes", sres[0]["value"])

            with patch.dict(os.environ, {"IDA_MCP_MAX_DBG_READ_BYTES": "16"}):
                dres = api_debug.dbg_read.__wrapped__({"addr": "0x1000", "size": 64})
                self.assertIn("exceeds maximum 16", dres[0]["error"])

            with patch.dict(os.environ, {"IDA_MCP_MAX_EXPORT_FUNCS": "2"}):
                with self.assertRaises(sync.IDAError):
                    api_analysis.export_funcs.__wrapped__(["0x1", "0x2", "0x3"])

            with patch.dict(os.environ, {"IDA_MCP_MAX_PAGE_SIZE": "10"}):
                page = utils.paginate(list(range(25)), 0, 0)
                self.assertEqual(len(page["data"]), 10)
                self.assertEqual(page["next_offset"], 10)

            with patch.dict(os.environ, {"IDA_MCP_MAX_PY_OUTPUT_CHARS": "50"}):
                pres = api_python.py_eval.__wrapped__("print('x' * 500)", new_locals=True)
                self.assertIn("truncated at 50 chars", pres["stdout"])
                self.assertLess(len(pres["stdout"]), 120)

    def test_output_cache_byte_ceiling_and_bounded_truncation_passes(self):
        rpc = load_ida_rpc_module()
        rpc._output_cache.clear()
        rpc._output_cache_sizes.clear()
        rpc._output_cache_total_bytes = 0

        old_max_bytes = rpc.OUTPUT_CACHE_MAX_BYTES
        rpc.OUTPUT_CACHE_MAX_BYTES = 100
        try:
            # Oversized single payload is skipped
            self.assertFalse(rpc._cache_output("too_big", {"v": "x" * 200}))
            self.assertIsNone(rpc.get_cached_output("too_big"))

            # Smaller entries evict oldest LRU to stay under byte ceiling
            self.assertTrue(rpc._cache_output("a", {"v": "x" * 40}))
            self.assertTrue(rpc._cache_output("b", {"v": "y" * 40}))
            self.assertTrue(rpc._cache_output("c", {"v": "z" * 40}))
            self.assertIsNone(rpc.get_cached_output("a"))
            self.assertIsNotNone(rpc.get_cached_output("c"))
            self.assertLessEqual(rpc._output_cache_total_bytes, 100)
        finally:
            rpc.OUTPUT_CACHE_MAX_BYTES = old_max_bytes

        # _truncate_value performs at most 3 json.dumps calls even on worst-case input
        dumps_calls = 0
        orig_dumps = rpc.json.dumps

        def counting_dumps(*args, **kwargs):
            nonlocal dumps_calls
            dumps_calls += 1
            return orig_dumps(*args, **kwargs)

        huge = {"fields": {f"k{i}": "x" * 5000 for i in range(40)}}
        with patch.object(rpc.json, "dumps", side_effect=counting_dumps):
            preview = rpc._truncate_value(huge)
        self.assertLessEqual(dumps_calls, 3)
        self.assertLessEqual(len(orig_dumps(preview)), rpc.OUTPUT_LIMIT_PREVIEW_MAX_CHARS)

    def test_memory_and_debug_cumulative_batch_limits(self):
        with _mocked_ida_env() as stubs:
            read_calls = 0
            dbg_read_calls = 0
            str_calls = 0

            def fake_get_bytes(ea, sz, *args):
                nonlocal read_calls
                read_calls += 1
                return b"\x41" * sz

            def fake_dbg_read(ea, sz):
                nonlocal dbg_read_calls
                dbg_read_calls += 1
                return b"\x90" * sz

            def fake_strlit(ea, length, strtype):
                nonlocal str_calls
                str_calls += 1
                return b"A" * 20

            stubs["ida_bytes"].get_bytes = fake_get_bytes
            stubs["ida_bytes"].is_loaded = lambda ea: True
            stubs["ida_bytes"].has_any_name = lambda ea: True
            stubs["ida_bytes"].get_item_size = lambda ea: 16
            stubs["ida_nalt"].get_tinfo = lambda tif, ea: False
            stubs["ida_typeinf"].tinfo_t = lambda: object()
            stubs["idaapi"].BADADDR = 0xFFFFFFFFFFFFFFFF
            stubs["idaapi"].get_strlit_contents = fake_strlit
            stubs["idaapi"].get_name_ea = lambda _from, name: 0x2000
            stubs["ida_idd"].get_dbg = lambda: object()
            stubs["ida_dbg"].is_debugger_on = lambda: True
            stubs["idaapi"].dbg_read_memory = fake_dbg_read

            api_memory = importlib.import_module("ida_pro_mcp.ida_mcp.api_memory")
            api_debug = importlib.import_module("ida_pro_mcp.ida_mcp.api_debug")
            sync = importlib.import_module("ida_pro_mcp.ida_mcp.sync")

            # Batch item cap enforced up front across get_bytes (including size==0),
            # get_string, get_int, get_global_value, and dbg_read
            with patch.dict(os.environ, {"IDA_MCP_MAX_BATCH_ITEMS": "2"}):
                with self.assertRaises(sync.IDAError):
                    api_memory.get_bytes.__wrapped__(
                        [{"addr": "0x1000", "size": 0}] * 3
                    )
                with self.assertRaises(sync.IDAError):
                    api_memory.get_string.__wrapped__(["0x1000", "0x1010", "0x1020"])
                with self.assertRaises(sync.IDAError):
                    api_memory.get_int.__wrapped__(
                        [{"addr": "0x1000", "ty": "u32"}] * 3
                    )
                with self.assertRaises(sync.IDAError):
                    api_memory.get_global_value.__wrapped__(["0x1000", "0x1010", "0x1020"])
                with self.assertRaises(sync.IDAError):
                    api_debug.dbg_read.__wrapped__(
                        [{"addr": "0x1000", "size": 0}] * 3
                    )

            # Cumulative byte budget in get_bytes stops later items before IDA read
            read_calls = 0
            with patch.dict(
                os.environ,
                {"IDA_MCP_MAX_READ_BYTES": "16", "IDA_MCP_MAX_BATCH_READ_BYTES": "20"},
            ):
                res = api_memory.get_bytes.__wrapped__(
                    [
                        {"addr": "0x1000", "size": 12},
                        {"addr": "0x1010", "size": 12},
                    ]
                )
                self.assertEqual(read_calls, 1)
                self.assertIsNotNone(res[0]["data"])
                self.assertIn("exceeds batch maximum 20", res[1]["error"])

            # Cumulative string byte budget in get_string
            str_calls = 0
            with patch.dict(
                os.environ,
                {"IDA_MCP_MAX_STRING_BYTES": "20", "IDA_MCP_MAX_BATCH_READ_BYTES": "30"},
            ):
                sres = api_memory.get_string.__wrapped__(["0x1000", "0x1020", "0x1040"])
                self.assertEqual(sres[0]["value"], "A" * 20)
                self.assertIn("exceeds batch maximum 30", sres[1]["error"])
                self.assertIn("exceeds batch maximum 30", sres[2]["error"])

            # Cumulative byte budget in get_global_value
            read_calls = 0
            with patch.dict(
                os.environ,
                {"IDA_MCP_MAX_GLOBAL_BYTES": "32", "IDA_MCP_MAX_BATCH_READ_BYTES": "24"},
            ):
                gres = api_memory.get_global_value.__wrapped__(["0x1000", "0x1010"])
                self.assertEqual(read_calls, 1)
                self.assertIsNotNone(gres[0]["value"])
                self.assertIn("exceeds batch maximum 24", gres[1]["error"])

            # Cumulative byte budget in dbg_read defaults to IDA_MCP_MAX_DBG_READ_BYTES
            dbg_read_calls = 0
            with patch.dict(os.environ, {"IDA_MCP_MAX_DBG_READ_BYTES": "16"}):
                os.environ.pop("IDA_MCP_MAX_BATCH_READ_BYTES", None)
                dres = api_debug.dbg_read.__wrapped__(
                    [
                        {"addr": "0x1000", "size": 10},
                        {"addr": "0x1010", "size": 10},
                    ]
                )
                self.assertEqual(dbg_read_calls, 1)
                self.assertEqual(dres[0]["size"], 10)
                self.assertIn("exceeds batch maximum 16", dres[1]["error"])

            # Invalid / non-positive env vars fall back to defaults cleanly
            with patch.dict(
                os.environ,
                {
                    "IDA_MCP_MAX_BATCH_ITEMS": "0",
                    "IDA_MCP_MAX_BATCH_READ_BYTES": "-5",
                    "IDA_MCP_MAX_READ_BYTES": "invalid",
                },
            ):
                res_ok = api_memory.get_bytes.__wrapped__({"addr": "0x1000", "size": 4})
                self.assertNotIn("error", res_ok[0])

    def test_global_preview_caps_and_span_based_bss_scanning(self):
        with _mocked_ida_env() as stubs:
            api_memory = importlib.import_module("ida_pro_mcp.ida_mcp.api_memory")
            utils = importlib.import_module("ida_pro_mcp.ida_mcp.utils")

            # 1) Small global is byte-for-byte identical (no truncation suffix)
            stubs["ida_bytes"].has_any_name = lambda ea: True
            stubs["ida_bytes"].get_item_size = lambda ea: 10
            stubs["ida_bytes"].get_bytes = lambda ea, sz, *args: bytes(range(sz))
            stubs["ida_bytes"].is_loaded = lambda ea: True
            stubs["ida_nalt"].get_tinfo = lambda tif, ea: False
            stubs["ida_typeinf"].tinfo_t = lambda: object()

            with patch.dict(os.environ, {"IDA_MCP_MAX_GLOBAL_BYTES": "16"}):
                small_val = api_memory.get_global_variable_value_internal(0x1000)
                self.assertEqual(small_val, " ".join(hex(b) for b in range(10)))
                self.assertNotIn("truncated", small_val)

            # 2) Large global clamps read size before read_bytes_bss_safe and appends suffix
            requested_sizes = []

            def recording_get_bytes(ea, sz, *args):
                requested_sizes.append(sz)
                return b"\x01" * sz

            stubs["ida_bytes"].get_bytes = recording_get_bytes
            stubs["ida_bytes"].get_item_size = lambda ea: 100000
            with patch.dict(os.environ, {"IDA_MCP_MAX_GLOBAL_BYTES": "16"}):
                big_val = api_memory.get_global_variable_value_internal(0x1000)
                self.assertEqual(requested_sizes, [16])
                self.assertIn("showing 16 of 100000 bytes", big_val)
                self.assertIn("get_bytes", big_val)

            # 3) char[] global applies IDA_MCP_MAX_STRING_BYTES before decoding
            class _CharElem:
                def is_decl_char(self):
                    return True

            class _CharArrayTinfo:
                def get_size(self):
                    return 0

                def is_array(self):
                    return True

                def get_array_element(self):
                    return _CharElem()

            stubs["ida_nalt"].get_tinfo = lambda tif, ea: True
            stubs["ida_typeinf"].tinfo_t = _CharArrayTinfo
            stubs["idaapi"].get_strlit_contents = lambda ea, length, strtype: b"Z" * 200
            with patch.dict(os.environ, {"IDA_MCP_MAX_STRING_BYTES": "12"}):
                str_global = api_memory.get_global_variable_value_internal(0x2000)
                self.assertTrue(str_global.startswith('"' + ("Z" * 12) + '"'))
                self.assertIn("truncated to 12 bytes", str_global)

            # 4) Span-based read_bytes_bss_safe keeps is_loaded bounded on 64 KiB .bss
            # and mixed .data/.bss ranges
            stubs["idaapi"].BADADDR = 0xFFFFFFFFFFFFFFFF
            is_loaded_calls = 0

            # Pure 64 KiB .bss range [0x10000, 0x20000)
            def bss_is_loaded(ea):
                nonlocal is_loaded_calls
                is_loaded_calls += 1
                return False

            stubs["ida_bytes"].is_loaded = bss_is_loaded
            stubs["ida_bytes"].get_bytes = lambda ea, sz, *args: None
            stubs["ida_bytes"].next_inited = lambda ea, maxea: stubs["idaapi"].BADADDR
            pure_bss = utils.read_bytes_bss_safe(0x10000, 65536)
            self.assertEqual(len(pure_bss), 65536)
            self.assertEqual(pure_bss, b"\x00" * 65536)
            self.assertLessEqual(is_loaded_calls, 2)

            # Mixed .data/.bss: loaded [0x10000, 0x10100) and [0x18000, 0x18080),
            # unloaded everywhere else in [0x10000, 0x20000)
            is_loaded_calls = 0
            loaded_ranges = [(0x10000, 0x10100), (0x18000, 0x18080)]

            def mixed_is_loaded(ea):
                nonlocal is_loaded_calls
                is_loaded_calls += 1
                return any(lo <= ea < hi for lo, hi in loaded_ranges)

            def mixed_get_bytes(ea, sz, *args):
                if args:
                    return None
                for lo, hi in loaded_ranges:
                    if lo <= ea and ea + sz <= hi:
                        return bytes((0xAA if lo == 0x10000 else 0xBB) for _ in range(sz))
                return None

            def mixed_next_inited(ea, maxea):
                for lo, hi in loaded_ranges:
                    if ea < lo < maxea:
                        return lo
                    if lo <= ea < hi and ea + 1 < hi:
                        return ea + 1
                return stubs["idaapi"].BADADDR

            stubs["ida_bytes"].is_loaded = mixed_is_loaded
            stubs["ida_bytes"].get_bytes = mixed_get_bytes
            stubs["ida_bytes"].next_inited = mixed_next_inited
            mixed = utils.read_bytes_bss_safe(0x10000, 65536)
            self.assertEqual(len(mixed), 65536)
            self.assertEqual(mixed[:0x100], b"\xAA" * 0x100)
            self.assertEqual(mixed[0x100:0x8000], b"\x00" * (0x8000 - 0x100))
            self.assertEqual(mixed[0x8000:0x8080], b"\xBB" * 0x80)
            self.assertEqual(mixed[0x8080:], b"\x00" * (65536 - 0x8080))
            self.assertLessEqual(is_loaded_calls, 10)


if __name__ == "__main__":
    unittest.main()
