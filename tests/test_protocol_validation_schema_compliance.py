"""Tests for JSON-RPC framing, protocol negotiation, strict validation, error signaling, and tool schemas."""

import importlib
import json
import os
import pathlib
import sys
import threading
import unittest
from typing import Annotated, NotRequired, TypedDict
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from _mcp_spec_support import McpHttpTestServer, McpServer, call_rpc
from test_perf_and_fixes import _mocked_ida_env
from ida_pro_mcp import idalib_supervisor as supmod
from ida_pro_mcp import server as server_mod


class FramingAndNullIdTests(unittest.TestCase):
    def test_dispatch_proxy_handles_malformed_frames_without_crashing(self):
        # Invalid JSON -> -32700
        resp = server_mod.dispatch_proxy(b"{not valid json")
        self.assertEqual(resp["error"]["code"], -32700)

        # Non-object JSON -> -32600
        for raw in (b"[]", b"123", b'"hello"', b"null"):
            resp = server_mod.dispatch_proxy(raw)
            self.assertEqual(resp["error"]["code"], -32600)

        # Wrong jsonrpc / missing method / non-string method -> -32600
        for obj in (
            {"jsonrpc": "1.0", "method": "ping", "id": 1},
            {"jsonrpc": "2.0", "id": 1},
            {"jsonrpc": "2.0", "method": 123, "id": 1},
        ):
            resp = server_mod.dispatch_proxy(obj)
            self.assertEqual(resp["error"]["code"], -32600)

    def test_dispatch_supervisor_handles_malformed_frames_without_crashing(self):
        resp = supmod.dispatch_supervisor(b"{broken")
        self.assertEqual(resp["error"]["code"], -32700)

        for raw in (b"[]", b"42", b'"str"'):
            resp = supmod.dispatch_supervisor(raw)
            self.assertEqual(resp["error"]["code"], -32600)

        for obj in (
            {"jsonrpc": "1.0", "method": "ping", "id": 1},
            {"jsonrpc": "2.0", "id": 1},
            {"jsonrpc": "2.0", "method": 99, "id": 1},
        ):
            resp = supmod.dispatch_supervisor(obj)
            self.assertEqual(resp["error"]["code"], -32600)

    def test_dispatch_proxy_returns_response_for_id_null(self):
        with patch.object(server_mod, "_proxy_to_ida", side_effect=ConnectionRefusedError("down")):
            resp = server_mod.dispatch_proxy(
                {"jsonrpc": "2.0", "method": "tools/list", "id": None}
            )
            self.assertIsNotNone(resp)
            self.assertIn("error", resp)
            self.assertIsNone(resp["id"])

            # True notification (no id key) returns None
            notif = server_mod.dispatch_proxy({"jsonrpc": "2.0", "method": "tools/list"})
            self.assertIsNone(notif)

    def test_dispatch_supervisor_returns_response_for_id_null(self):
        resp = supmod._handle_resources_read(
            {"jsonrpc": "2.0", "method": "resources/read", "params": {"uri": "ida://x"}, "id": None}
        )
        self.assertIsNotNone(resp)
        self.assertIn("error", resp)
        self.assertIsNone(resp["id"])

        notif = supmod._handle_resources_read(
            {"jsonrpc": "2.0", "method": "resources/read", "params": {"uri": "ida://x"}}
        )
        self.assertIsNone(notif)

    def test_stdio_survives_malformed_json_line(self):
        srv = McpServer("stdio-malformed")
        in_r, in_w = os.pipe()
        out_r, out_w = os.pipe()
        stdin_file = os.fdopen(in_r, "rb", buffering=0)
        stdout_file = os.fdopen(out_w, "wb", buffering=0)
        client_in = os.fdopen(in_w, "wb", buffering=0)
        client_out = os.fdopen(out_r, "rb", buffering=0)

        t = threading.Thread(target=srv.stdio, args=(stdin_file, stdout_file), daemon=True)
        t.start()
        try:
            client_in.write(b"{bad json\n")
            client_in.write(b'{"jsonrpc":"2.0","id":7,"method":"ping"}\n')
            client_in.flush()
            r1 = json.loads(client_out.readline().decode("utf-8"))
            r2 = json.loads(client_out.readline().decode("utf-8"))
            self.assertEqual(r1["error"]["code"], -32700)
            self.assertEqual(r2["id"], 7)
            self.assertEqual(r2["result"], {})
        finally:
            client_in.close()
            t.join(timeout=2.0)
            client_out.close()
            stdin_file.close()
            stdout_file.close()


class CancellationForwardingTests(unittest.TestCase):
    def test_dispatch_proxy_forwards_notifications_cancelled(self):
        forwarded = []
        done = threading.Event()

        def _capture(payload, timeout=None):
            forwarded.append(payload)
            done.set()

        with patch.object(
            server_mod,
            "_proxy_to_ida",
            side_effect=_capture,
        ):
            res = server_mod.dispatch_proxy(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": {"requestId": 42, "reason": "stop"},
                }
            )
            self.assertTrue(done.wait(timeout=2.0))
        self.assertIsNone(res)
        self.assertEqual(len(forwarded), 1)
        self.assertEqual(forwarded[0]["method"], "notifications/cancelled")
        self.assertEqual(forwarded[0]["params"]["requestId"], 42)

    def test_dispatch_supervisor_forwards_notifications_cancelled_to_workers(self):
        class _FakeProc:
            pid = 111
            def poll(self):
                return None

        sup = supmod.IdalibSupervisor(supmod.McpServer("sup-cancel"))
        worker = supmod.WorkerSession(
            session_id="w1",
            input_path="/tmp/bin",
            filename="bin",
            host="127.0.0.1",
            port=12345,
            process=_FakeProc(),
        )
        sup.sessions["w1"] = worker
        forwarded = []
        done = threading.Event()

        def _capture_worker(w, payload, timeout=None):
            forwarded.append((w.session_id, payload))
            done.set()
            return {}

        sup._worker_rpc = _capture_worker  # type: ignore[method-assign]

        old_sup = supmod.supervisor
        supmod.supervisor = sup
        try:
            res = supmod.dispatch_supervisor(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": {"requestId": 99, "reason": "abort"},
                }
            )
            self.assertTrue(done.wait(timeout=2.0))
        finally:
            supmod.supervisor = old_sup

        self.assertIsNone(res)
        self.assertEqual(len(forwarded), 1)
        self.assertEqual(forwarded[0][0], "w1")
        self.assertEqual(forwarded[0][1]["params"]["requestId"], 99)


class InitializeProtocolVersionNegotiationTests(unittest.TestCase):
    def test_initialize_after_http_post_on_same_thread_never_returns_null(self):
        srv = McpServer("init-reuse")
        # Simulate HTTP POST setting and clearing _protocol_version on this thread
        srv._protocol_version.data = "2025-06-18"
        delattr(srv._protocol_version, "data")

        res = call_rpc(
            srv,
            "initialize",
            protocolVersion="2025-06-18",
            capabilities={},
            clientInfo={"name": "test", "version": "1.0"},
        )
        self.assertEqual(res["protocolVersion"], "2025-06-18")

        # Even if something explicitly set _protocol_version.data = None, still falls back
        srv._protocol_version.data = None
        res2 = call_rpc(
            srv,
            "initialize",
            protocolVersion="2024-11-05",
            capabilities={},
            clientInfo={"name": "test", "version": "1.0"},
        )
        self.assertEqual(res2["protocolVersion"], "2024-11-05")

    def test_initialize_over_http_repeatedly_returns_string_protocol_version(self):
        srv = McpServer("init-http")
        with McpHttpTestServer(srv) as harness:
            for _ in range(3):
                _, _, body = harness.post_jsonrpc(
                    "initialize",
                    params={
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "pytest", "version": "1"},
                    },
                )
                self.assertIsInstance(body["result"]["protocolVersion"], str)
                self.assertTrue(body["result"]["protocolVersion"])


class StrictRecursiveParamValidationTests(unittest.TestCase):
    def setUp(self):
        class _Item(TypedDict):
            addr: str
            size: int
            label: NotRequired[str]

        self.srv = McpServer("strict-validation")

        @self.srv.tool
        def take_int(n: int) -> int:
            """Take an int."""
            return n

        @self.srv.tool
        def take_float(x: float) -> float:
            """Take a float."""
            return x

        @self.srv.tool
        def take_list(vals: list[int]) -> int:
            """Take list of ints."""
            return sum(vals)

        @self.srv.tool
        def take_dict(mapping: dict[str, int]) -> int:
            """Take dict of str -> int."""
            return sum(mapping.values())

        @self.srv.tool
        def take_td(item: _Item) -> str:
            """Take a TypedDict."""
            return item["addr"]

    def _dispatch_call(self, name: str, arguments: dict) -> dict:
        return self.srv.registry.dispatch(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
        )

    def test_bool_rejected_for_int_and_float(self):
        for val in (True, False):
            r_int = self._dispatch_call("take_int", {"n": val})
            self.assertEqual(r_int["error"]["code"], -32602)
            r_float = self._dispatch_call("take_float", {"x": val})
            self.assertEqual(r_float["error"]["code"], -32602)

        # Non-bool int still accepted for float
        ok = self._dispatch_call("take_float", {"x": 3})
        self.assertEqual(ok["result"]["structuredContent"]["result"], 3.0)

    def test_list_and_dict_recursive_validation(self):
        bad_list = self._dispatch_call("take_list", {"vals": [1, "two", 3]})
        self.assertEqual(bad_list["error"]["code"], -32602)

        bad_list_bool = self._dispatch_call("take_list", {"vals": [1, True]})
        self.assertEqual(bad_list_bool["error"]["code"], -32602)

        bad_dict = self._dispatch_call("take_dict", {"mapping": {"a": 1, "b": "nope"}})
        self.assertEqual(bad_dict["error"]["code"], -32602)

        ok = self._dispatch_call("take_dict", {"mapping": {"a": 1, "b": 2}})
        self.assertEqual(ok["result"]["structuredContent"]["result"], 3)

    def test_typed_dict_strict_keys_and_field_types(self):
        missing = self._dispatch_call("take_td", {"item": {"addr": "0x1"}})
        self.assertEqual(missing["error"]["code"], -32602)

        extra = self._dispatch_call("take_td", {"item": {"addr": "0x1", "size": 4, "bogus": 1}})
        self.assertEqual(extra["error"]["code"], -32602)

        bad_field = self._dispatch_call("take_td", {"item": {"addr": "0x1", "size": True}})
        self.assertEqual(bad_field["error"]["code"], -32602)

        ok = self._dispatch_call("take_td", {"item": {"addr": "0x1", "size": 4, "label": "ok"}})
        self.assertEqual(ok["result"]["structuredContent"]["result"], "0x1")


class ErrorSignalingAndFullSchemaComplianceTests(unittest.TestCase):
    def test_runtime_tool_failures_return_is_error_true(self):
        # Supervisor idb_close failure -> isError: true via tools/call
        old_sup = supmod.supervisor
        supmod.supervisor = supmod.IdalibSupervisor(supmod.McpServer("err-test"))
        try:
            resp = supmod.dispatch_supervisor(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "idb_close", "arguments": {"database": "missing"}},
                }
            )
            self.assertIn("result", resp)
            self.assertTrue(resp["result"]["isError"])
        finally:
            supmod.supervisor = old_sup

        # py_eval and idb_save runtime failures -> isError: true via MCP_SERVER tools/call
        with _mocked_ida_env() as stubs:
            stubs["ida_loader"].get_path = lambda _t: ""
            ida_mcp = importlib.import_module("ida_pro_mcp.ida_mcp")
            srv = ida_mcp.MCP_SERVER

            py_resp = srv.registry.dispatch(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "py_eval", "arguments": {"code": "1 / 0", "new_locals": True}},
                }
            )
            self.assertIn("result", py_resp)
            self.assertTrue(py_resp["result"]["isError"])

            save_resp = srv.registry.dispatch(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "idb_save", "arguments": {}},
                }
            )
            self.assertIn("result", save_resp)
            self.assertTrue(save_resp["result"]["isError"])

    def test_all_tools_have_closed_typed_schemas_and_complete_descriptions(self):
        # Check supervisor local tools + _inject_database_arg preservation
        sup = supmod.IdalibSupervisor(supmod.McpServer("schema-check"))
        injected = sup._inject_database_arg(
            {"name": "decompile", "inputSchema": {"type": "object", "properties": {}, "required": []}}
        )
        self.assertIs(injected["inputSchema"]["additionalProperties"], False)

        for t in supmod.mcp._mcp_tools_list()["tools"]:
            self.assertIs(t["inputSchema"].get("additionalProperties"), False, t["name"])
            for pname, pschema in t["inputSchema"].get("properties", {}).items():
                self.assertTrue(pschema.get("description", "").strip(), (t["name"], pname))

        # Check all IDA MCP tools (including dbg extension)
        with _mocked_ida_env():
            ida_mcp = importlib.import_module("ida_pro_mcp.ida_mcp")
            srv = ida_mcp.MCP_SERVER
            srv._enabled_extensions.data = set(srv._extensions_registry.keys())
            tools = srv._mcp_tools_list()["tools"]
            self.assertGreaterEqual(len(tools), 80)

            for t in tools:
                name = t["name"]
                inp = t["inputSchema"]
                self.assertIs(inp.get("additionalProperties"), False, name)
                for pname, pschema in inp.get("properties", {}).items():
                    self.assertTrue(pschema.get("description", "").strip(), (name, pname))
                    if pschema.get("type") == "object":
                        self.assertTrue(
                            "properties" in pschema or "additionalProperties" in pschema,
                            f"Bare untyped dict in input {name}.{pname}",
                        )
                out = t.get("outputSchema")
                if out and out.get("type") == "object":
                    self.assertTrue(
                        "properties" in out or "anyOf" in out or "additionalProperties" in out,
                        f"Bare untyped dict in output of {name}",
                    )

            imports_tool = next(t for t in tools if t["name"] == "imports")
            self.assertEqual(imports_tool["inputSchema"]["properties"]["offset"].get("default"), 0)


if __name__ == "__main__":
    unittest.main()
