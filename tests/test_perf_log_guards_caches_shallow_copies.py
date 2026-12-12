"""Regression tests for DEBUG log guards, serialized payload/preview reuse,
per-tool schema caching, pre-compiled resource URI regexes, and shallow copies
in the idalib supervisor.
"""

import copy
import http.client
import importlib
import json
import logging
import os
import pathlib
import re
import sys
import unittest
from typing import Annotated, TypedDict
from unittest.mock import patch

from jsonschema import Draft202012Validator

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from _mcp_spec_support import (
    McpHttpTestServer,
    McpServer,
    call_rpc,
    load_ida_rpc_module,
)
from ida_pro_mcp import idalib_supervisor as supmod

_zeromcp_pkg = McpServer.__module__.rsplit(".", 1)[0]
_jsonrpc_mod = importlib.import_module(f"{_zeromcp_pkg}.jsonrpc")
_mcp_mod = importlib.import_module(f"{_zeromcp_pkg}.mcp")


class _ListHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())


class JsonRpcDebugLogGuardTests(unittest.TestCase):
    def test_info_level_performs_zero_json_dumps_for_logging(self):
        reg = _jsonrpc_mod.JsonRpcRegistry()

        @reg.method
        def echo(payload: dict) -> dict:
            return {"echo": payload}

        old_level = _jsonrpc_mod.logger.level
        _jsonrpc_mod.logger.setLevel(logging.INFO)
        try:
            with patch.object(
                _jsonrpc_mod.json, "dumps", side_effect=AssertionError("unexpected json.dumps")
            ):
                resp = reg.dispatch({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "echo",
                    "params": {"payload": {"a": 1, "b": "x" * 500}},
                })
            self.assertEqual(resp["result"], {"echo": {"a": 1, "b": "x" * 500}})
        finally:
            _jsonrpc_mod.logger.setLevel(old_level)

    def test_debug_level_emits_identical_truncated_log_lines(self):
        reg = _jsonrpc_mod.JsonRpcRegistry()

        @reg.method
        def echo(payload: str) -> dict:
            return {"data": payload}

        handler = _ListHandler()
        old_level = _jsonrpc_mod.logger.level
        old_propagate = _jsonrpc_mod.logger.propagate
        _jsonrpc_mod.logger.setLevel(logging.DEBUG)
        _jsonrpc_mod.logger.propagate = False
        _jsonrpc_mod.logger.addHandler(handler)
        try:
            long_val = "z" * 300
            params = {"payload": long_val}
            resp = reg.dispatch({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "echo",
                "params": params,
            })
            self.assertEqual(resp["result"], {"data": long_val})
        finally:
            _jsonrpc_mod.logger.removeHandler(handler)
            _jsonrpc_mod.logger.setLevel(old_level)
            _jsonrpc_mod.logger.propagate = old_propagate

        expected_params = json.dumps(params, default=str)[:200] + "..."
        expected_result = json.dumps({"data": long_val}, default=str)[:200] + "..."
        self.assertEqual(len(handler.messages), 2)
        self.assertEqual(handler.messages[0], f"[MCP] >> echo({expected_params})")
        self.assertRegex(
            handler.messages[1],
            rf"^\[MCP\] << echo \(\d+\.\dms\) {re.escape(expected_result)}$",
        )


class OutputLimitSerializationReuseTests(unittest.TestCase):
    def _fresh_truncated_server(self):
        rpc = load_ida_rpc_module()
        srv = rpc.McpServer("reuse-test")
        original = srv.registry.methods["tools/call"]

        def patched(name, arguments=None, _meta=None):
            response = original(name, arguments, _meta)
            return rpc._limit_output_response(response)

        srv.registry.methods["tools/call"] = patched
        return rpc, srv

    def test_under_limit_reuses_serialized_text_with_zero_dumps_and_falls_back_cleanly(self):
        rpc = load_ida_rpc_module()
        payload = {"items": [{"name": "f0", "addr": "0x1000"}], "count": 1}
        rpc_mcp_mod = importlib.import_module(rpc.McpServer.__module__)
        with patch.dict(os.environ, {"IDA_MCP_LEGACY_DUAL_PAYLOAD": "1"}):
            response_with_text = rpc_mcp_mod.build_tool_call_envelope(payload)

        with patch.object(
            rpc.json, "dumps", side_effect=AssertionError("should reuse content[0].text")
        ):
            out = rpc._limit_output_response(response_with_text)
        self.assertIs(out, response_with_text)

        # Fallback when content is omitted
        response_without_content = {"structuredContent": payload, "isError": False}
        out_no_content = rpc._limit_output_response(response_without_content)
        self.assertIs(out_no_content, response_without_content)

        # Fallback when modern compact summary is present on an over-limit payload
        huge_payload = {"items": [{"name": f"n{i}", "value": i} for i in range(5000)], "count": 5000}
        modern_response = {
            "structuredContent": huge_payload,
            "content": [
                {
                    "type": "text",
                    "text": "Structured result (2 fields) returned in structuredContent.",
                }
            ],
            "isError": False,
        }
        truncated = rpc._limit_output_response(modern_response)
        self.assertIn("_meta", truncated)
        self.assertTrue(truncated["_meta"]["ida_mcp"]["output_truncated"])
        self.assertLessEqual(
            len(json.dumps(truncated["structuredContent"])),
            rpc.OUTPUT_LIMIT_PREVIEW_MAX_CHARS,
        )

    def test_under_limit_tools_call_uses_two_json_dumps_at_info_level(self):
        class _Small(TypedDict):
            items: list[str]
            count: int

        for legacy_env in ("0", "1"):
            with self.subTest(legacy_dual_payload=legacy_env):
                rpc, srv = self._fresh_truncated_server()

                @srv.tool
                def small_tool() -> _Small:
                    """Return a small structured payload."""
                    return {"items": ["a", "b", "c"], "count": 3}

                old_level = _jsonrpc_mod.logger.level
                _jsonrpc_mod.logger.setLevel(logging.INFO)
                orig_dumps = json.dumps
                dumps_count = 0

                def counting_dumps(*args, **kwargs):
                    nonlocal dumps_count
                    dumps_count += 1
                    return orig_dumps(*args, **kwargs)

                try:
                    with (
                        patch.dict(os.environ, {"IDA_MCP_LEGACY_DUAL_PAYLOAD": legacy_env}),
                        McpHttpTestServer(srv) as harness,
                    ):
                        # Pre-serialize client request before counting server-side json.dumps
                        req_body = orig_dumps({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {"name": "small_tool", "arguments": {}},
                        }).encode("utf-8")
                        with patch.object(json, "dumps", side_effect=counting_dumps):
                            conn = http.client.HTTPConnection(harness.host, harness.port, timeout=5)
                            try:
                                conn.request(
                                    "POST",
                                    "/mcp",
                                    body=req_body,
                                    headers={
                                        "Content-Type": "application/json",
                                        "Accept": "application/json",
                                    },
                                )
                                http_resp = conn.getresponse()
                                status = http_resp.status
                                raw = http_resp.read()
                            finally:
                                conn.close()
                    resp = json.loads(raw.decode("utf-8"))
                    self.assertEqual(status, 200)
                    self.assertEqual(resp["result"]["structuredContent"]["count"], 3)
                    # Exactly 2 server-side json.dumps calls at INFO level:
                    # - Modern mode: 0 (log) + 0 (summary) + 1 (rpc limit check) + 1 (HTTP envelope)
                    # - Legacy mode: 0 (log) + 1 (content[0].text) + 0 (reused by rpc) + 1 (HTTP envelope)
                    self.assertEqual(dumps_count, 2)
                finally:
                    _jsonrpc_mod.logger.setLevel(old_level)

    def test_over_limit_reuses_preview_serialization_and_preserves_invariants(self):
        class _Row(TypedDict):
            name: str
            value: int

        class _Big(TypedDict):
            items: list[_Row]
            count: int

        rpc, srv = self._fresh_truncated_server()

        @srv.tool
        def big_tool() -> _Big:
            """Return an over-limit list."""
            return {
                "items": [{"name": f"fn_{i}", "value": i} for i in range(5000)],
                "count": 5000,
            }

        tools = call_rpc(srv, "tools/list")["tools"]
        schema = next(t for t in tools if t["name"] == "big_tool")["outputSchema"]

        # In legacy dual-payload mode, _limit_output_response must NOT re-serialize
        # either the full payload (reuses content[0]["text"]) or the preview (reuses
        # serialized preview from _truncate_value_with_serialized).
        orig_dumps = rpc.json.dumps
        rpc_dumps_count = 0

        def counting_rpc_dumps(*args, **kwargs):
            nonlocal rpc_dumps_count
            rpc_dumps_count += 1
            return orig_dumps(*args, **kwargs)

        with (
            patch.dict(os.environ, {"IDA_MCP_LEGACY_DUAL_PAYLOAD": "1"}),
            patch.object(json, "dumps", side_effect=counting_rpc_dumps),
        ):
            result = call_rpc(srv, "tools/call", name="big_tool", arguments={})

        # Total 2 json.dumps calls across build_tool_call_envelope + _limit_output_response:
        # 1 for initial content[0]["text"] in build_tool_call_envelope,
        # 1 for tier-0 preview budget check in _truncate_value_with_serialized
        # (0 for full payload check, 0 for cache sizing, 0 for re-serializing preview).
        self.assertEqual(rpc_dumps_count, 2)
        self.assertTrue(result["_meta"]["ida_mcp"]["output_truncated"])
        self.assertIn("download_url", result["_meta"]["ida_mcp"])
        Draft202012Validator(schema).validate(result["structuredContent"])
        self.assertLessEqual(
            len(orig_dumps(result["structuredContent"])),
            rpc.OUTPUT_LIMIT_PREVIEW_MAX_CHARS,
        )
        self.assertEqual(
            json.loads(result["content"][0]["text"]),
            result["structuredContent"],
        )


class ToolSchemaAndResourceRegexCacheTests(unittest.TestCase):
    def test_tools_list_caches_schemas_and_respects_direct_dict_mutations_and_extensions(self):
        srv = McpServer("schema-cache", extensions={"dbg": {"dbg_step"}})
        gen_calls = 0
        orig_gen = srv._generate_tool_schema

        def counting_gen(name, func):
            nonlocal gen_calls
            gen_calls += 1
            return orig_gen(name, func)

        srv._generate_tool_schema = counting_gen  # type: ignore[method-assign]

        @srv.tool
        def tool_a(x: Annotated[int, "arg"]) -> int:
            """Tool A."""
            return x

        @srv.tool
        def tool_b(y: Annotated[str, "arg"]) -> str:
            """Tool B."""
            return y

        @srv.tool
        def dbg_step() -> bool:
            """Debugger step."""
            return True

        # First call generates tool_a and tool_b (dbg_step hidden by ?ext=)
        r1 = srv._mcp_tools_list()
        self.assertEqual([t["name"] for t in r1["tools"]], ["tool_a", "tool_b"])
        self.assertEqual(gen_calls, 2)

        # Second call hits cache with zero regenerations
        r2 = srv._mcp_tools_list()
        self.assertEqual([t["name"] for t in r2["tools"]], ["tool_a", "tool_b"])
        self.assertEqual(gen_calls, 2)

        # Direct dict mutation (like http.py config toggle or @unsafe removal)
        del srv.tools.methods["tool_b"]
        r3 = srv._mcp_tools_list()
        self.assertEqual([t["name"] for t in r3["tools"]], ["tool_a"])
        self.assertEqual(gen_calls, 2)

        # Direct replacement of function under same name invalidates entry
        def tool_a_v2(x: Annotated[str, "new arg"]) -> str:
            """Tool A v2."""
            return x

        srv.tools.methods["tool_a"] = tool_a_v2
        r4 = srv._mcp_tools_list()
        self.assertEqual(r4["tools"][0]["description"], "Tool A v2.")
        self.assertEqual(gen_calls, 3)

        # Toggling ?ext=dbg immediately exposes dbg_step
        srv._enabled_extensions.data = {"dbg"}
        r5 = srv._mcp_tools_list()
        self.assertEqual({t["name"] for t in r5["tools"]}, {"tool_a", "dbg_step"})
        self.assertEqual(gen_calls, 4)

    def test_resources_read_reuses_compiled_patterns_and_invalidates_on_reregister(self):
        srv = McpServer("regex-cache")

        @srv.resource("ida://idb/metadata")
        def get_meta() -> dict:
            return {"kind": "meta"}

        @srv.resource("ida://func/{addr}/xref/{kind}")
        def get_xref(addr: str, kind: str) -> dict:
            return {"addr": addr, "kind": kind}

        orig_compile = _mcp_mod.re.compile
        compile_calls = 0

        def counting_compile(*args, **kwargs):
            nonlocal compile_calls
            compile_calls += 1
            return orig_compile(*args, **kwargs)

        with patch.object(_mcp_mod.re, "compile", side_effect=counting_compile):
            r1 = srv._mcp_resources_read("ida://func/0x401000/xref/code")
            self.assertEqual(
                json.loads(r1["contents"][0]["text"]),
                {"addr": "0x401000", "kind": "code"},
            )
            # Compiled both patterns on first pass
            self.assertEqual(compile_calls, 2)
            pattern_obj = srv._resource_regex_cache["ida://func/{addr}/xref/{kind}"]
            self.assertIsInstance(pattern_obj, re.Pattern)

            # Subsequent reads reuse the exact compiled Pattern objects
            for addr in ("0x401010", "0x401020", "0x401030"):
                r = srv._mcp_resources_read(f"ida://func/{addr}/xref/data")
                self.assertEqual(
                    json.loads(r["contents"][0]["text"]),
                    {"addr": addr, "kind": "data"},
                )
            self.assertEqual(compile_calls, 2)
            self.assertIs(
                srv._resource_regex_cache["ida://func/{addr}/xref/{kind}"],
                pattern_obj,
            )

            # Re-registering the URI invalidates its cache entry
            @srv.resource("ida://func/{addr}/xref/{kind}")
            def get_xref(addr: str, kind: str) -> dict:  # noqa: F811
                return {"addr": addr, "kind": kind, "v": 2}

            self.assertNotIn("ida://func/{addr}/xref/{kind}", srv._resource_regex_cache)
            r_v2 = srv._mcp_resources_read("ida://func/0x5000/xref/code")
            self.assertEqual(
                json.loads(r_v2["contents"][0]["text"]),
                {"addr": "0x5000", "kind": "code", "v": 2},
            )
            self.assertEqual(compile_calls, 3)


class SupervisorShallowCopyTests(unittest.TestCase):
    def test_worker_tools_resources_and_handle_tools_call_avoid_deepcopy_and_preserve_immutability(self):
        sup = supmod.IdalibSupervisor(supmod.McpServer("sup-shallow-test"))
        sample_tool = {
            "name": "list_funcs",
            "description": "List functions",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "filter": {"type": "string"},
                },
                "required": ["filter"],
            },
        }
        sample_resource = {
            "uri": "ida://idb/metadata",
            "name": "metadata",
            "mimeType": "application/json",
        }
        fake_worker = supmod.WorkerSession(
            session_id="db1",
            input_path="/tmp/test.bin",
            filename="test.bin",
            host="127.0.0.1",
            port=12345,
        )

        forwarded_payloads: list[dict] = []

        def fake_worker_rpc(worker, payload, timeout=None):
            method = payload.get("method")
            if method == "tools/list":
                return {"jsonrpc": "2.0", "id": 1, "result": {"tools": [sample_tool]}}
            if method == "resources/list":
                return {"jsonrpc": "2.0", "id": 1, "result": {"resources": [sample_resource]}}
            forwarded_payloads.append(payload)
            return {
                "jsonrpc": "2.0",
                "id": payload.get("id"),
                "result": {"content": [{"type": "text", "text": "ok"}], "isError": False},
            }

        sup._schema_or_idle_worker = lambda: fake_worker  # type: ignore[method-assign]
        sup._worker_rpc = fake_worker_rpc  # type: ignore[method-assign]
        sup.sessions["db1"] = fake_worker
        sup.resolve_session = lambda db: fake_worker  # type: ignore[method-assign]

        old_sup = supmod.supervisor
        supmod.supervisor = sup
        try:
            with patch.object(
                copy, "deepcopy", side_effect=AssertionError("copy.deepcopy must not be called")
            ):
                # 1. worker_tools (miss + hit) without mutating sample_tool or cache
                tools1 = sup.worker_tools()
                tools2 = sup.worker_tools()
                self.assertEqual(len(tools1), 1)
                self.assertEqual(tools1, tools2)
                self.assertIsNot(tools1, tools2)
                self.assertIn("database", tools1[0]["inputSchema"]["properties"])
                self.assertIn("database", tools1[0]["inputSchema"]["required"])
                # Original sample_tool and its nested structures must remain untouched
                self.assertNotIn("database", sample_tool["inputSchema"]["properties"])
                self.assertEqual(sample_tool["inputSchema"]["required"], ["filter"])
                # Mutating returned list does not corrupt cache
                tools1.append({"name": "extra"})
                self.assertEqual(len(sup.worker_tools()), 1)

                # 2. worker_resources (miss + hit)
                res1 = sup.worker_resources("resources/list")
                res2 = sup.worker_resources("resources/list")
                self.assertEqual(res1, [sample_resource])
                self.assertIsNot(res1, res2)
                res1.append({"uri": "ida://extra"})
                self.assertEqual(len(sup.worker_resources("resources/list")), 1)

                # 3. _handle_tools_call leaves caller's request_obj and arguments unmodified
                nested_queries = [{"addr": "0x1000", "count": 50}]
                caller_args = {"database": "db1", "queries": nested_queries, "offset": 0}
                caller_params = {"name": "list_funcs", "arguments": caller_args}
                caller_req = {
                    "jsonrpc": "2.0",
                    "id": 99,
                    "method": "tools/call",
                    "params": caller_params,
                }
                resp = supmod._handle_tools_call(caller_req)
                self.assertEqual(resp["id"], 99)
                self.assertEqual(len(forwarded_payloads), 1)
                fwd = forwarded_payloads[0]
                self.assertNotIn("database", fwd["params"]["arguments"])
                self.assertEqual(fwd["params"]["arguments"]["offset"], 0)
                # Shallow copy shares nested objects without deep copying
                self.assertIs(fwd["params"]["arguments"]["queries"], nested_queries)
                # Caller dicts remain completely unmodified
                self.assertEqual(caller_args["database"], "db1")
                self.assertIs(caller_req["params"], caller_params)
                self.assertIs(caller_params["arguments"], caller_args)
        finally:
            supmod.supervisor = old_sup


if __name__ == "__main__":
    unittest.main()
