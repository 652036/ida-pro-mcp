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

    def test_get_global_value_enforces_global_byte_and_string_caps(self):
        with _mocked_ida_env() as stubs:
            four_mib = 4 * 1024 * 1024
            max_requested = 0
            symbols = {
                "big_buf": (0x100000, four_mib),
                "small_buf": (0x200000, 12),
                "scalar_u64": (0x300000, 8),
                "big_str": (0x400000, 0),
                "short_str": (0x500000, 0),
            }
            addr_to_size = {ea: sz for ea, sz in symbols.values()}

            class _FakeElem:
                def is_decl_char(self):
                    return True

            class _FakeTinfo:
                def __init__(self):
                    self._size = 0
                    self._is_char_array = False

                def get_size(self):
                    return self._size

                def is_array(self):
                    return self._is_char_array

                def get_array_element(self):
                    return _FakeElem()

            def fake_get_tinfo(tif, ea):
                if ea in (0x400000, 0x500000):
                    tif._size = 0
                    tif._is_char_array = True
                    return True
                return False

            def fake_get_bytes(ea, sz, *args):
                nonlocal max_requested
                max_requested = max(max_requested, sz)
                return bytes([0xAA]) * sz

            stubs["ida_typeinf"].tinfo_t = _FakeTinfo
            stubs["ida_nalt"].get_tinfo = fake_get_tinfo
            stubs["idaapi"].get_name_ea = lambda _from, name: (
                symbols[name][0] if name in symbols else stubs["idaapi"].BADADDR
            )
            stubs["ida_bytes"].has_any_name = lambda ea: ea in addr_to_size
            stubs["ida_bytes"].get_item_size = lambda ea: addr_to_size[ea]
            stubs["ida_bytes"].get_bytes = fake_get_bytes
            stubs["ida_bytes"].is_loaded = lambda ea: True
            stubs["ida_bytes"].get_qword = lambda ea: 0x1122334455667788
            stubs["idaapi"].get_strlit_contents = lambda ea, length, strtype: (
                b"A" * 500 if ea == 0x400000 else b"Yes, %s is correct!\n"
            )

            api_memory = importlib.import_module("ida_pro_mcp.ida_mcp.api_memory")

            # Default 8192-byte cap on a 4 MiB global
            res_4m = api_memory.get_global_value.__wrapped__("big_buf")
            val_4m = res_4m[0]["value"]
            self.assertLessEqual(max_requested, 8192)
            self.assertLessEqual(len(val_4m), 45_000)
            self.assertIn("8192", val_4m)
            self.assertIn(str(four_mib), val_4m)
            self.assertIn("get_bytes", val_4m)

            # Custom IDA_MCP_MAX_GLOBAL_BYTES override
            max_requested = 0
            with patch.dict(os.environ, {"IDA_MCP_MAX_GLOBAL_BYTES": "16"}):
                res_custom = api_memory.get_global_value.__wrapped__("big_buf")
                val_custom = res_custom[0]["value"]
                self.assertEqual(max_requested, 16)
                self.assertTrue(val_custom.startswith(" ".join(["0xaa"] * 16)))
                self.assertIn("16", val_custom)
                self.assertIn(str(four_mib), val_custom)
                self.assertIn("get_bytes", val_custom)

                # Small global (<= cap) remains byte-for-byte identical without suffix
                res_small = api_memory.get_global_value.__wrapped__("small_buf")
                self.assertEqual(res_small[0]["value"], " ".join(["0xaa"] * 12))

                # Scalar globals preserve exact hex integer formatting even under tiny cap
                with patch.dict(os.environ, {"IDA_MCP_MAX_GLOBAL_BYTES": "4"}):
                    res_scalar = api_memory.get_global_value.__wrapped__("scalar_u64")
                    self.assertEqual(res_scalar[0]["value"], "0x1122334455667788")

            # Unsized char[] respects IDA_MCP_MAX_STRING_BYTES before decoding/quoting
            with patch.dict(os.environ, {"IDA_MCP_MAX_STRING_BYTES": "32"}):
                res_big_str = api_memory.get_global_value.__wrapped__("big_str")
                val_big_str = res_big_str[0]["value"]
                self.assertEqual(
                    val_big_str,
                    f'"{"A" * 32}"... [truncated to 32 bytes]',
                )

                res_short_str = api_memory.get_global_value.__wrapped__("short_str")
                self.assertEqual(res_short_str[0]["value"], '"Yes, %s is correct!"')

            # A second preview cannot borrow bytes already spent on the first.
            with patch.dict(os.environ, {
                "IDA_MCP_MAX_GLOBAL_BYTES": "16",
                "IDA_MCP_MAX_BATCH_READ_BYTES": "24",
            }):
                values = api_memory.get_global_value.__wrapped__(["big_buf", "small_buf"])
                self.assertIn("truncated", values[0]["value"])
                self.assertIn("remaining batch budget", values[1]["error"])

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

                # Multi-region cumulative byte cap on get_bytes
                read_calls = []

                def tracking_get_bytes(ea, sz, *args):
                    read_calls.append((ea, sz))
                    return b"\x11" * sz

                stubs["ida_bytes"].get_bytes = tracking_get_bytes
                batch_res = api_memory.get_bytes.__wrapped__([
                    {"addr": "0x1000", "size": 10},
                    {"addr": "0x2000", "size": 10},
                    {"addr": "0x3000", "size": 6},
                ])
                self.assertNotIn("error", batch_res[0])
                self.assertIn("exceeds batch maximum 16", batch_res[1]["error"])
                self.assertIsNone(batch_res[1]["data"])
                self.assertNotIn("error", batch_res[2])
                self.assertEqual(sum(sz for _, sz in read_calls), 16)
                stubs["ida_bytes"].get_bytes = lambda ea, sz, *args: b"\x00" * sz

            with patch.dict(os.environ, {"IDA_MCP_MAX_BATCH_ITEMS": "2"}):
                # size == 0 items still count toward IDA_MCP_MAX_BATCH_ITEMS
                with self.assertRaises(sync.IDAError) as ctx:
                    api_memory.get_bytes.__wrapped__([
                        {"addr": "0x1000", "size": 0},
                        {"addr": "0x2000", "size": 0},
                        {"addr": "0x3000", "size": 0},
                    ])
                self.assertIn("IDA_MCP_MAX_BATCH_ITEMS", str(ctx.exception))

                with self.assertRaises(sync.IDAError):
                    api_memory.get_int.__wrapped__([
                        {"addr": "0x1000", "ty": "u8"},
                        {"addr": "0x1001", "ty": "u8"},
                        {"addr": "0x1002", "ty": "u8"},
                    ])

                with self.assertRaises(sync.IDAError):
                    api_memory.get_string.__wrapped__(["0x1000", "0x2000", "0x3000"])

                with self.assertRaises(sync.IDAError):
                    api_memory.get_global_value.__wrapped__(["0x1000", "0x2000", "0x3000"])

                with self.assertRaises(sync.IDAError):
                    api_debug.dbg_read.__wrapped__([
                        {"addr": "0x1000", "size": 0},
                        {"addr": "0x2000", "size": 0},
                        {"addr": "0x3000", "size": 0},
                    ])

            with patch.dict(os.environ, {"IDA_MCP_MAX_READ_BYTES": "12"}):
                int_res = api_memory.get_int.__wrapped__([
                    {"addr": "0x1000", "ty": "u64"},
                    {"addr": "0x1008", "ty": "u64"},
                    {"addr": "0x1010", "ty": "u32"},
                ])
                self.assertEqual(int_res[0]["value"], 0)
                self.assertIn("exceeds batch maximum 12", int_res[1]["error"])
                self.assertIsNone(int_res[1]["value"])
                self.assertEqual(int_res[2]["value"], 0)

            with patch.dict(os.environ, {"IDA_MCP_MAX_STRING_BYTES": "32"}):
                sres = api_memory.get_string.__wrapped__("0x1000")
                self.assertIn("truncated to 32 bytes", sres[0]["value"])

                strlit_calls = []

                def tracking_strlit(ea, length, strtype):
                    strlit_calls.append(ea)
                    return b"A" * 500

                stubs["idaapi"].get_strlit_contents = tracking_strlit
                sbatch = api_memory.get_string.__wrapped__(["0x1000", "0x2000"])
                self.assertIn("truncated to 32 bytes", sbatch[0]["value"])
                self.assertIn("exceeds batch maximum 32", sbatch[1]["error"])
                self.assertIsNone(sbatch[1]["value"])
                # Second item rejected before calling IDA
                self.assertEqual(strlit_calls, [0x1000])
                stubs["idaapi"].get_strlit_contents = lambda ea, length, strtype: b"A" * 500

            # get_global_value per-item and cumulative byte caps
            class _FakeTinfo:
                def get_size(self):
                    return 0

                def is_array(self):
                    return False

            stubs["ida_typeinf"].tinfo_t = _FakeTinfo
            stubs["ida_nalt"].get_tinfo = lambda tif, ea: False
            stubs["ida_bytes"].has_any_name = lambda ea: True
            stubs["ida_bytes"].get_item_size = lambda ea: 32 if ea == 0x5000 else 10
            stubs["idaapi"].BADADDR = 0xFFFFFFFFFFFFFFFF

            with patch.dict(os.environ, {"IDA_MCP_MAX_READ_BYTES": "16"}):
                gres_big = api_memory.get_global_value.__wrapped__("0x5000")
                self.assertIn("exceeds maximum 16", gres_big[0]["error"])

                gres_batch = api_memory.get_global_value.__wrapped__(["0x1000", "0x2000"])
                self.assertNotIn("error", gres_batch[0])
                self.assertIn("exceeds remaining batch budget", gres_batch[1]["error"])
                self.assertIsNone(gres_batch[1]["value"])

            with patch.dict(os.environ, {"IDA_MCP_MAX_DBG_READ_BYTES": "16"}):
                dres = api_debug.dbg_read.__wrapped__({"addr": "0x1000", "size": 64})
                self.assertIn("exceeds maximum 16", dres[0]["error"])

                dbg_calls = []

                def tracking_dbg_read(ea, sz):
                    dbg_calls.append((ea, sz))
                    return b"\x90" * sz

                stubs["idaapi"].dbg_read_memory = tracking_dbg_read
                dbatch = api_debug.dbg_read.__wrapped__([
                    {"addr": "0x1000", "size": 10},
                    {"addr": "0x2000", "size": 10},
                    {"addr": "0x3000", "size": 6},
                ])
                self.assertIsNone(dbatch[0]["error"])
                self.assertEqual(dbatch[0]["size"], 10)
                self.assertIn("exceeds batch maximum 16", dbatch[1]["error"])
                self.assertIsNone(dbatch[1]["data"])
                self.assertIsNone(dbatch[2]["error"])
                self.assertEqual(dbatch[2]["size"], 6)
                self.assertEqual(sum(sz for _, sz in dbg_calls), 16)
                stubs["idaapi"].dbg_read_memory = lambda ea, sz: b"\x90" * sz

            # Invalid and non-positive env overrides fall back safely to defaults
            with patch.dict(
                os.environ,
                {
                    "IDA_MCP_MAX_BATCH_ITEMS": "0",
                    "IDA_MCP_MAX_READ_BYTES": "-5",
                    "IDA_MCP_MAX_BATCH_READ_BYTES": "not-an-int",
                    "IDA_MCP_MAX_DBG_READ_BYTES": "0",
                    "IDA_MCP_MAX_DBG_BATCH_READ_BYTES": "-1",
                },
            ):
                self.assertEqual(
                    api_memory._get_memory_limit(
                        "IDA_MCP_MAX_BATCH_ITEMS", api_memory._DEFAULT_MAX_BATCH_ITEMS
                    ),
                    api_memory._DEFAULT_MAX_BATCH_ITEMS,
                )
                self.assertEqual(
                    api_memory._get_memory_limit(
                        "IDA_MCP_MAX_READ_BYTES", api_memory._DEFAULT_MAX_READ_BYTES
                    ),
                    api_memory._DEFAULT_MAX_READ_BYTES,
                )
                self.assertEqual(
                    api_memory._get_batch_byte_limit(
                        "IDA_MCP_MAX_BATCH_READ_BYTES", api_memory._DEFAULT_MAX_READ_BYTES
                    ),
                    api_memory._DEFAULT_MAX_READ_BYTES,
                )
                self.assertEqual(
                    api_debug._get_max_dbg_read_bytes(),
                    api_debug._DEFAULT_MAX_DBG_READ_BYTES,
                )
                self.assertEqual(
                    api_memory._get_batch_byte_limit(
                        "IDA_MCP_MAX_DBG_BATCH_READ_BYTES",
                        api_debug._DEFAULT_MAX_DBG_READ_BYTES,
                    ),
                    api_debug._DEFAULT_MAX_DBG_READ_BYTES,
                )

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

    def test_get_bytes_http_mcp_enforces_cumulative_batch_ceiling(self):
        with _mocked_ida_env() as stubs:
            bytes_read_total = 0

            def counting_get_bytes(ea, sz, *args):
                nonlocal bytes_read_total
                bytes_read_total += sz
                return b"\x00" * sz

            stubs["ida_bytes"].get_bytes = counting_get_bytes
            stubs["ida_bytes"].is_loaded = lambda ea: True

            api_memory = importlib.import_module("ida_pro_mcp.ida_mcp.api_memory")
            srv = McpServer("memory-batch-cap-test")
            srv.tool(api_memory.get_bytes.__wrapped__)

            resp = call_rpc(
                srv,
                "tools/call",
                name="get_bytes",
                arguments={
                    "regions": [
                        {"addr": "0x401000", "size": 1024 * 1024}
                        for _ in range(4)
                    ]
                },
            )
            self.assertFalse(resp.get("isError", False))
            self.assertLessEqual(bytes_read_total, api_memory._DEFAULT_MAX_READ_BYTES)
            structured = resp["structuredContent"]["result"]
            self.assertEqual(len(structured), 4)
            self.assertNotIn("error", structured[0])
            for rejected in structured[1:]:
                self.assertIsNone(rejected["data"])
                self.assertIn("exceeds batch maximum", rejected["error"])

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


if __name__ == "__main__":
    unittest.main()
