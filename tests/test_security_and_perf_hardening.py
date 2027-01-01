"""Regression tests for the nine bundled security and performance hardening fixes."""

from __future__ import annotations

import builtins
import hashlib
import http.client
import importlib
import json
import os
import pathlib
import re
import shlex
import socket
import sys
import tempfile
import threading
import time
import types
import unittest
from urllib.parse import urlencode
import zlib

from _mcp_spec_support import McpHttpTestServer, load_ida_rpc_module
from test_perf_and_fixes import _mocked_ida_env


def _extract_csrf_token(html_body: str) -> str:
    match = re.search(
        r'<input\s+type="hidden"\s+name="csrf_token"\s+value="([^"]+)"',
        html_body,
    )
    if not match:
        raise AssertionError("csrf_token hidden input not found in /config.html")
    return match.group(1)


class _LiveConfigServer:
    """Real HTTP server running IdaMcpHttpRequestHandler via mcp_server.serve()."""

    def __init__(self, http_mod, mcp_server):
        self.http_mod = http_mod
        self.mcp_server = mcp_server
        self.port = 0

    def __enter__(self):
        self.mcp_server.serve(
            host="127.0.0.1",
            port=0,
            background=True,
            threaded=True,
            request_handler=self.http_mod.IdaMcpHttpRequestHandler,
        )
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            httpd = getattr(self.mcp_server, "_http_server", None)
            if httpd is not None and httpd.server_address[1]:
                self.port = httpd.server_address[1]
                return self
            time.sleep(0.01)
        raise RuntimeError("HTTP server failed to bind")

    def __exit__(self, *_exc):
        self.mcp_server.stop()

    def request(
        self,
        method: str,
        path: str,
        *,
        body: bytes | str | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], str]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            hdrs = dict(headers or {})
            hdrs.setdefault("Host", f"127.0.0.1:{self.port}")
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read().decode("utf-8", errors="replace")
            return resp.status, dict(resp.getheaders()), data
        finally:
            conn.close()


# ============================================================================
# Solutions 1 & 2: Startup Tool Ceiling + /config CSRF & Strict CORS Policy
# ============================================================================


class HttpConfigSecurityHardeningTests(unittest.TestCase):
    def _make_config_env(self, stubs):
        store: dict[str, object] = {}

        def fake_get(key, default=None):
            return store.get(key, default)

        def fake_set(key, value):
            store[key] = value
            return True

        fake_get.__wrapped__ = fake_get
        fake_set.__wrapped__ = fake_set

        http_mod = importlib.import_module("ida_pro_mcp.ida_mcp.http")
        rpc_mod = importlib.import_module("ida_pro_mcp.ida_mcp.rpc")

        def list_funcs_tool():
            """List functions."""
            return []

        def decompile_tool():
            """Decompile function."""
            return ""

        def py_eval_tool(code: str = "1 + 1"):
            """Execute Python."""
            return eval(code)  # noqa: S307 - test stub only

        mcp_server = rpc_mod.McpServer("test-config-security")
        mcp_server.tools.methods = {
            "list_funcs": list_funcs_tool,
            "decompile": decompile_tool,
            "py_eval": py_eval_tool,
        }
        mcp_server.cors_allowed_origins = mcp_server.cors_localhost

        http_mod.config_json_get = fake_get
        http_mod.config_json_set = fake_set
        http_mod._cached_cors_policy = "local"
        http_mod.MCP_UNSAFE = {"py_eval"}
        http_mod._TOOL_CEILING = None
        http_mod.ORIGINAL_TOOLS = mcp_server.tools.methods.copy()
        return http_mod, mcp_server, store

    def test_startup_tool_ceiling_blocks_checkbox_and_profile_re_enable(self):
        with _mocked_ida_env() as stubs:
            http_mod, mcp_server, store = self._make_config_env(stubs)

            # Simulate idalib_server.py without --unsafe and with --profile (list_funcs only)
            mcp_server.tools.methods.pop("py_eval", None)
            mcp_server.tools.methods.pop("decompile", None)
            http_mod.sync_tool_ceiling(mcp_server.tools)

            with _LiveConfigServer(http_mod, mcp_server) as srv:
                status, _, html_body = srv.request("GET", "/config.html")
                self.assertEqual(status, 200)
                self.assertIn("list_funcs", html_body)
                self.assertNotIn("py_eval", html_body)
                self.assertNotIn("decompile", html_body)
                csrf = _extract_csrf_token(html_body)

                # Attempt 1: Checkbox POST trying to re-enable py_eval
                body = urlencode(
                    {
                        "csrf_token": csrf,
                        "cors_policy": "local",
                        "list_funcs": "list_funcs",
                        "py_eval": "py_eval",
                    }
                )
                status, _, _ = srv.request(
                    "POST",
                    "/config",
                    body=body,
                    headers={
                        "Origin": f"http://127.0.0.1:{srv.port}",
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                )
                self.assertEqual(status, 302)
                self.assertNotIn("py_eval", mcp_server.tools.methods)
                self.assertIn("list_funcs", mcp_server.tools.methods)
                self.assertNotIn("py_eval", store.get("enabled_tools", {}))

                # Attempt 2: apply_profile POST trying to enable py_eval and decompile
                body = urlencode(
                    {
                        "csrf_token": csrf,
                        "cors_policy": "local",
                        "apply_profile": "Apply profile",
                        "profile_text": "py_eval\ndecompile\nlist_funcs\n",
                    }
                )
                status, _, _ = srv.request(
                    "POST",
                    "/config",
                    body=body,
                    headers={
                        "Origin": f"http://127.0.0.1:{srv.port}",
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                )
                self.assertEqual(status, 302)
                self.assertEqual(set(mcp_server.tools.methods.keys()), {"list_funcs"})
                self.assertEqual(store.get("enabled_tools"), {"list_funcs": True})

                # Permitted tool can still be toggled off and back on
                body_off = urlencode({"csrf_token": csrf, "cors_policy": "local"})
                status, _, _ = srv.request(
                    "POST",
                    "/config",
                    body=body_off,
                    headers={
                        "Origin": f"http://127.0.0.1:{srv.port}",
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                )
                self.assertEqual(status, 302)
                self.assertEqual(set(mcp_server.tools.methods.keys()), set())

                body_on = urlencode(
                    {
                        "csrf_token": csrf,
                        "cors_policy": "local",
                        "list_funcs": "list_funcs",
                    }
                )
                status, _, _ = srv.request(
                    "POST",
                    "/config",
                    body=body_on,
                    headers={
                        "Origin": f"http://127.0.0.1:{srv.port}",
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                )
                self.assertEqual(status, 302)
                self.assertEqual(set(mcp_server.tools.methods.keys()), {"list_funcs"})

    def test_config_csrf_same_origin_and_cors_policy_validation(self):
        with _mocked_ida_env() as stubs:
            http_mod, mcp_server, store = self._make_config_env(stubs)

            with _LiveConfigServer(http_mod, mcp_server) as srv:
                status, _, html_body = srv.request("GET", "/config.html")
                self.assertEqual(status, 200)
                csrf = _extract_csrf_token(html_body)

                # Cross-port localhost Origin is blocked with 403 even with valid CSRF token
                status, _, _ = srv.request(
                    "POST",
                    "/config",
                    body=urlencode(
                        {"csrf_token": csrf, "cors_policy": "unrestricted"}
                    ),
                    headers={
                        "Origin": "http://localhost:9999",
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                )
                self.assertEqual(status, 403)
                self.assertNotEqual(mcp_server.cors_allowed_origins, "*")

                # Same-origin POST without CSRF token returns 403
                status, _, _ = srv.request(
                    "POST",
                    "/config",
                    body=urlencode({"cors_policy": "unrestricted"}),
                    headers={
                        "Origin": f"http://127.0.0.1:{srv.port}",
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                )
                self.assertEqual(status, 403)

                # Invalid cors_policy returns 400 and is not persisted
                status, headers, _ = srv.request(
                    "POST",
                    "/config",
                    body=urlencode(
                        {
                            "csrf_token": csrf,
                            "cors_policy": "invalid_policy_marker\r\nSet-Cookie: evil=1",
                        }
                    ),
                    headers={
                        "Origin": f"http://127.0.0.1:{srv.port}",
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                )
                self.assertEqual(status, 400)
                self.assertNotIn("set-cookie", {k.lower() for k in headers})
                self.assertNotIn("cors_policy", store)

                # Non-latin-1 invalid cors_policy returns 400 cleanly instead of UnicodeEncodeError
                status, _, _ = srv.request(
                    "POST",
                    "/config",
                    body=urlencode({"csrf_token": csrf, "cors_policy": "☃"}),
                    headers={
                        "Origin": f"http://127.0.0.1:{srv.port}",
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                )
                self.assertEqual(status, 400)

                # Non-ASCII CSRF token returns 403 cleanly instead of TypeError
                status, _, _ = srv.request(
                    "POST",
                    "/config",
                    body=urlencode({"csrf_token": "é", "cors_policy": "local"}),
                    headers={
                        "Origin": f"http://127.0.0.1:{srv.port}",
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                )
                self.assertEqual(status, 403)

                # Switching to direct mode works, and subsequent same-origin /config POST still works
                status, _, _ = srv.request(
                    "POST",
                    "/config",
                    body=urlencode({"csrf_token": csrf, "cors_policy": "direct"}),
                    headers={
                        "Origin": f"http://127.0.0.1:{srv.port}",
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                )
                self.assertEqual(status, 302)
                self.assertIsNone(mcp_server.cors_allowed_origins)

                status, _, _ = srv.request(
                    "POST",
                    "/config",
                    body=urlencode({"csrf_token": csrf, "cors_policy": "local"}),
                    headers={
                        "Origin": f"http://127.0.0.1:{srv.port}",
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                )
                self.assertEqual(status, 302)
                self.assertEqual(
                    mcp_server.cors_allowed_origins, mcp_server.cors_localhost
                )

            # Fail closed on unrecognized stored cors_policy
            store["cors_policy"] = "invalid_policy_marker"
            self.assertEqual(
                http_mod.get_cors_policy(13337),
                "http://127.0.0.1:13337 http://localhost:13337",
            )
            mcp_server.cors_allowed_origins = "*"
            http_mod._apply_cors_policy_to_server(mcp_server, "invalid_policy_marker")
            self.assertIsNone(mcp_server.cors_allowed_origins)


# ============================================================================
# Solution 3: External Base URL Validation & Shell-Quoted download_hint
# ============================================================================


class ExternalBaseUrlAndDownloadHintTests(unittest.TestCase):
    def test_normalize_external_base_url_rejects_injection_and_preserves_valid(self):
        rpc = load_ida_rpc_module()
        mcp_mod = sys.modules[rpc.McpServer.__module__]
        norm = mcp_mod._normalize_external_base_url

        # Valid URLs including IPv6 and clean prefix
        self.assertEqual(norm("http://127.0.0.1:13337/"), "http://127.0.0.1:13337")
        self.assertEqual(norm("https://mcp.example.com/ida/proxy/"), "https://mcp.example.com/ida/proxy")
        self.assertEqual(norm("http://[::1]:13337/base"), "http://[::1]:13337/base")

        # Malicious / malformed URLs rejected
        bad_urls = [
            "http://example.invalid/prefix|echo_marker",
            "http://example.invalid/base && echo_marker",
            "http://example.invalid/$(whoami)",
            "http://example.invalid/foo'bar",
            'http://example.invalid/foo"bar',
            "http://user:pass@example.invalid/base",
            "http://example.invalid:0/base",
            "http://example.invalid:70000/base",
            "http://example.invalid:80abc/base",
            "http://example.invalid/base?a=1",
            "http://example.invalid/base#frag",
            "javascript:alert(1)",
        ]
        for bad in bad_urls:
            with self.subTest(url=bad):
                self.assertIsNone(norm(bad))

    def test_derive_external_base_url_gates_untrusted_proxy_peer(self):
        rpc = load_ida_rpc_module()
        mcp_mod = sys.modules[rpc.McpServer.__module__]
        derive = mcp_mod._derive_external_base_url

        headers = {
            "Host": "127.0.0.1:13337",
            mcp_mod.EXTERNAL_BASE_HEADER: "https://spoofed.example/base",
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": "spoofed.example",
            "X-Forwarded-Prefix": "/evil",
        }
        # Untrusted remote peer -> proxy headers ignored, falls back to Host
        self.assertEqual(
            derive(headers, bound_host="127.0.0.1", bound_port=13337, client_host="203.0.113.5"),
            "http://127.0.0.1:13337",
        )
        # Trusted loopback peer with malicious shell metacharacters -> falls back to Host
        malicious_headers = {
            "Host": "127.0.0.1:13337",
            mcp_mod.EXTERNAL_BASE_HEADER: "http://example.invalid/prefix|echo_marker",
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": "spoofed.invalid",
            "X-Forwarded-Prefix": "/base && echo_marker",
        }
        self.assertEqual(
            derive(malicious_headers, bound_host="127.0.0.1", bound_port=13337, client_host="127.0.0.1"),
            "http://127.0.0.1:13337",
        )

    def test_http_truncated_response_rejects_malicious_headers_and_quotes_hint(self):
        rpc = load_ida_rpc_module()
        srv = rpc.McpServer("test-url-injection")
        original = srv.registry.methods["tools/call"]

        def patched(name, arguments=None, _meta=None):
            return rpc._limit_output_response(original(name, arguments, _meta))

        srv.registry.methods["tools/call"] = patched

        @srv.tool
        def big_blob() -> dict:
            """Return a large dict to trigger truncation."""
            return {"data": "A" * 60000}

        with McpHttpTestServer(srv) as harness:
            status, _, response = harness.post_jsonrpc(
                "tools/call",
                {"name": "big_blob", "arguments": {}},
                extra_headers={
                    "X-IDA-MCP-External-Base": "http://example.invalid/prefix|echo_marker",
                    "X-Forwarded-Proto": "https",
                    "X-Forwarded-Host": "spoofed.invalid",
                    "X-Forwarded-Prefix": "/base && echo_marker",
                },
            )

        self.assertEqual(status, 200)
        meta = response["result"]["_meta"]["ida_mcp"]
        self.assertNotIn("echo_marker", meta["download_url"])
        self.assertNotIn("spoofed.invalid", meta["download_url"])
        self.assertNotIn("echo_marker", meta["download_hint"])
        self.assertNotIn("spoofed.invalid", meta["download_hint"])
        self.assertIn(shlex.quote(meta["download_url"]), meta["download_hint"])


# ============================================================================
# Solution 4: idb_save Path Confinement
# ============================================================================


class IdbSaveConfinementTests(unittest.TestCase):
    def test_idb_save_confines_destination_to_active_idb_directory(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir).resolve()
            idb_dir = root / "idb_workspace"
            outside_dir = root / "outside_dir"
            idb_dir.mkdir()
            outside_dir.mkdir()

            current_idb = idb_dir / "sample.i64"
            current_idb.write_bytes(b"IDB")
            outside_canary = outside_dir / "target.txt"
            outside_canary.write_text("ORIGINAL_CONTENT", encoding="utf-8")
            outside_i64 = outside_dir / "escape.i64"
            symlink_escape = idb_dir / "link_escape.i64"
            os.symlink(outside_i64, symlink_escape)

            save_calls: list[tuple[str | None, int]] = []

            with _mocked_ida_env() as stubs:
                stubs["ida_loader"].PATH_TYPE_IDB = 1
                stubs["ida_loader"].DBFL_COMP = 2
                stubs["ida_loader"].get_path = lambda _t: str(current_idb)

                def fake_save(dest, flags):
                    save_calls.append((dest, flags))
                    return True

                stubs["ida_loader"].save_database = fake_save
                api_core = importlib.import_module("ida_pro_mcp.ida_mcp.api_core")
                rpc_mod = importlib.import_module("ida_pro_mcp.ida_mcp.rpc")

                # Reject outside path, traversal, symlink, directory, non-IDB ext, null byte
                bad_paths = [
                    str(outside_canary),
                    str(outside_i64),
                    "../outside_dir/escape.i64",
                    str(symlink_escape),
                    str(idb_dir),
                    "notes.txt",
                    "bad\x00name.i64",
                ]
                for bad in bad_paths:
                    with self.subTest(path=bad):
                        res = api_core.idb_save.__wrapped__(bad)
                        self.assertIsInstance(res, rpc_mod.ToolErrorResult)
                        self.assertFalse(res["ok"])
                self.assertEqual(save_calls, [])
                self.assertEqual(outside_canary.read_text(encoding="utf-8"), "ORIGINAL_CONTENT")

                # Allow empty path (in-place save)
                res_inplace = api_core.idb_save.__wrapped__("")
                self.assertTrue(res_inplace["ok"])
                self.assertEqual(save_calls[-1], (None, 0))

                # Allow valid in-directory .i64 and .idb paths
                res_rel = api_core.idb_save.__wrapped__("backup.i64")
                self.assertTrue(res_rel["ok"])
                self.assertEqual(save_calls[-1], (str(idb_dir / "backup.i64"), 2))

                res_idb = api_core.idb_save.__wrapped__(str(idb_dir / "copy.idb"))
                self.assertTrue(res_idb["ok"])
                self.assertEqual(save_calls[-1], (str(idb_dir / "copy.idb"), 2))


# ============================================================================
# Solution 5: int_convert Size, Input Length, and Batch Bounds
# ============================================================================


class IntConvertBoundsTests(unittest.TestCase):
    def test_int_convert_rejects_oversized_negative_boolean_and_huge_batches(self):
        with _mocked_ida_env():
            api_core = importlib.import_module("ida_pro_mcp.ida_mcp.api_core")

            # Oversized byte size rejected immediately
            res = api_core.int_convert([{"text": "1", "size": 1048576}])
            self.assertIsNone(res[0]["result"])
            self.assertIn("out of bounds", res[0]["error"])

            # Negative size rejected
            res = api_core.int_convert([{"text": "1", "size": -4}])
            self.assertIsNone(res[0]["result"])
            self.assertIn("out of bounds", res[0]["error"])

            # Boolean size rejected (bool subclasses int in Python)
            for bval in (True, False):
                res = api_core.int_convert([{"text": "1", "size": bval}])
                self.assertIsNone(res[0]["result"])
                self.assertIn("Invalid size", res[0]["error"])

            # Oversized 0x hex string rejected before int(text, 0)
            res = api_core.int_convert([{"text": "0x" + ("f" * 5000)}])
            self.assertIsNone(res[0]["result"])
            self.assertIn("Input length exceeds", res[0]["error"])

            # Oversized batch rejected
            res = api_core.int_convert([{"text": "1", "size": 8}] * 300)
            self.assertEqual(len(res), 1)
            self.assertIsNone(res[0]["result"])
            self.assertIn("Too many inputs", res[0]["error"])

            # Normal conversions and O(1) auto-size preserved
            res = api_core.int_convert(
                [
                    {"text": "0", "size": 0},
                    {"text": "0x41"},
                    {"text": "-128"},
                    {"text": "128"},
                    {"text": "0x" + ("ab" * 32), "size": 64},
                ]
            )
            self.assertEqual(res[0]["result"]["bytes"], "00")
            self.assertEqual(res[1]["result"]["ascii"], "A")
            self.assertEqual(res[2]["result"]["bytes"], "80")
            self.assertEqual(res[3]["result"]["bytes"], "80 00")
            self.assertIsNone(res[4]["error"])


# ============================================================================
# Solution 6: Bounded Linear-Time Regex Matching & Deadline Checks
# ============================================================================


class SafeRegexAndDeadlineTests(unittest.TestCase):
    def test_compile_safe_regex_and_tools_reject_redos_fast(self):
        with _mocked_ida_env() as stubs:
            utils = importlib.import_module("ida_pro_mcp.ida_mcp.utils")
            api_core = importlib.import_module("ida_pro_mcp.ida_mcp.api_core")
            rpc_mod = importlib.import_module("ida_pro_mcp.ida_mcp.rpc")

            # Unsafe patterns rejected by compile_safe_regex
            for bad in (
                "(a+)+$",
                "(a*)*",
                "(a+){2,}",
                r"(a)\1",
                "(a|ab)+",
                "(a|a){2}X",
                "(a|a){10}(a|a){10}X",
                ".*.*.*X",
                "a.*.*b",
                "(.*)(.*)(.*)(.*)(.*)Z",
                "(.*)_(.*)_(.*)Z",
                "(?s:.*)(?s:.*)(?s:.*)Z",
                "(?:.*|x)(?:.*|x)(?:.*|x)Z",
                "(?:.*|x)_(?:.*|x)_(?:.*|x)Z",
                "a+(?:|b)c+",
                "a*a*a*a*a*a*a*b",
                "(a+)(a+)",
                "a+_b+_c+",
                "(.*)()(.*)",
                r"a*\Ba*",
                ("a{0,10}" * 5) + "b",
                ("a{0,10}" * 9) + "b",
                ("a?" * 24) + ("a" * 24) + "b",
                ("(?:a|a)" * 22) + "b",
                "a+a?a+",
                "a+a{0,3}a+",
                "a" * 600,
            ):
                with self.subTest(pattern=bad):
                    with self.assertRaises(ValueError):
                        utils.compile_safe_regex(bad)

            # Valid regexes still work
            rx = utils.compile_safe_regex(r"^(?:sub|func)_[0-9a-f]+$", re.IGNORECASE)
            self.assertIsNotNone(rx.search("sub_401000"))
            for good, sample in (
                (r"^a+$", "a" * 22),
                (r"foo.*bar.*baz", "foo_123_bar_456_baz"),
                (r"^sub_[0-9a-f]+_[0-9]+$", "sub_401000_42"),
                (r"(?:foo.*bar|baz.*qux|alpha.*beta)", "alpha_1_beta"),
                (r"([a-z]+)_([0-9a-f]+)", "func_deadbeef"),
                (r"^(?!.*debug).*main$", "release_main"),
            ):
                with self.subTest(valid_pattern=good):
                    compiled = utils.compile_safe_regex(good)
                    self.assertIsNotNone(compiled.search(sample))

            # compile_pattern_matcher rejects unsafe regex & overlong glob
            for bad_matcher in (
                "/(a+)+$/",
                "/(.*)(.*)(.*)(.*)(.*)Z/",
                "/(?s:.*)(?s:.*)(?s:.*)Z/",
                "/(?:.*|x)(?:.*|x)(?:.*|x)Z/",
                "/a*a*a*a*a*a*a*b/",
                f"/{'a{0,10}' * 9}b/",
                f"/{'a?' * 24}{'a' * 24}b/",
                f"/{'(?:a|a)' * 22}b/",
                "*" * 600,
            ):
                with self.subTest(bad_matcher=bad_matcher):
                    with self.assertRaises(ValueError):
                        utils.compile_pattern_matcher(bad_matcher)

            # Verify fnmatch.translate / glob matching stays linear on Python 3.11+
            if sys.version_info >= (3, 11):
                glob_matcher = utils.compile_pattern_matcher("*a" * 12 + "*b")
                t0 = time.monotonic()
                self.assertFalse(glob_matcher("a" * 60 + "x"))
                self.assertLess(time.monotonic() - t0, 0.05)

            # find_regex rejects ReDoS & bypass patterns in < 50ms while allowing benign ^a+$
            orig_cache = api_core._get_strings_cache
            try:
                api_core._get_strings_cache = lambda: [(0x401000, "a" * 25 + "x")]
                res_ok = api_core.find_regex.__wrapped__(pattern="^a+x$")
                self.assertNotIsInstance(res_ok, rpc_mod.ToolErrorResult)
                self.assertEqual(res_ok["n"], 1)

                for bad_pat in (
                    "(a+)+$",
                    "(.*)(.*)(.*)(.*)(.*)Z",
                    "(?s:.*)(?s:.*)(?s:.*)Z",
                    "(?:.*|x)(?:.*|x)(?:.*|x)Z",
                    "a*a*a*a*a*a*a*b",
                    ("a{0,10}" * 9) + "b",
                    ("a?" * 24) + ("a" * 24) + "b",
                    ("(?:a|a)" * 22) + "b",
                ):
                    with self.subTest(find_regex_pattern=bad_pat):
                        t0 = time.monotonic()
                        res = api_core.find_regex.__wrapped__(pattern=bad_pat)
                        elapsed = time.monotonic() - t0
                        self.assertLess(elapsed, 0.05)
                        self.assertIsInstance(res, rpc_mod.ToolErrorResult)
                        self.assertIn("Invalid regex", res["error"])

                # Deadline check bails cleanly inside find_regex loop
                api_core._get_strings_cache = lambda: [
                    (0x401000 + i, f"str_{i}") for i in range(4096)
                ]
                orig_deadline = api_core.get_tool_deadline
                try:
                    api_core.get_tool_deadline = lambda: time.monotonic() - 1.0
                    res_dl = api_core.find_regex.__wrapped__(pattern="str_")
                    self.assertEqual(res_dl["n"], 0)
                    self.assertIn("next", res_dl["cursor"])
                finally:
                    api_core.get_tool_deadline = orig_deadline
            finally:
                api_core._get_strings_cache = orig_cache

            # search_text rejects ReDoS & bypass patterns with ToolErrorResult
            for bad_pat in (
                "(a+)+$",
                "(.*)(.*)(.*)(.*)(.*)Z",
                "(?s:.*)(?s:.*)(?s:.*)Z",
                "(?:.*|x)(?:.*|x)(?:.*|x)Z",
                "a*a*a*a*a*a*a*b",
            ):
                with self.subTest(search_text_pattern=bad_pat):
                    res_st = api_core.search_text.__wrapped__(pattern=bad_pat, regex=True)
                    self.assertIsInstance(res_st, rpc_mod.ToolErrorResult)
                    self.assertIn("invalid regex", res_st["error"].lower())

            # list_funcs and func_query reject ReDoS patterns cleanly with empty page
            stubs["idautils"].Functions = lambda: [0x401000]
            stubs["idaapi"].get_func = lambda ea: types.SimpleNamespace(
                start_ea=ea, end_ea=ea + 0x10
            )
            stubs["ida_funcs"].get_func_name = lambda _ea: "a" * 25 + "!"
            res_lf = api_core.list_funcs.__wrapped__({"filter": "/(a+)+$/"})
            self.assertEqual(res_lf[0]["data"], [])
            res_fq = api_core.func_query.__wrapped__({"name_regex": "(a+)+$"})
            self.assertEqual(res_fq[0]["data"], [])


# ============================================================================
# Solution 7: Streaming type_query & is_union()
# ============================================================================


class TypeQueryStreamingTests(unittest.TestCase):
    def test_type_query_streams_names_first_and_uses_is_union(self):
        with _mocked_ida_env() as stubs:
            tinfo_allocs = 0
            udt_details_calls = 0
            total_types = 2000

            class FakeTinfo:
                def __init__(self):
                    nonlocal tinfo_allocs
                    tinfo_allocs += 1
                    self._ord = 0

                def get_numbered_type(self, _til, ordinal):
                    if 1 <= ordinal <= total_types:
                        self._ord = ordinal
                        return True
                    return False

                def get_type_name(self):
                    return f"TargetType_{self._ord:04d}" if self._ord % 200 == 0 else f"OtherType_{self._ord:04d}"

                def get_size(self):
                    return self._ord * 4

                def is_enum(self):
                    return False

                def is_typedef(self):
                    return False

                def is_func(self):
                    return False

                def is_ptr(self):
                    return False

                def is_udt(self):
                    return True

                def is_union(self):
                    return self._ord % 2 == 0

                def get_udt_details(self, _udt):
                    nonlocal udt_details_calls
                    udt_details_calls += 1
                    return True

                def __str__(self):
                    return f"struct {self.get_type_name()}"

            stubs["ida_typeinf"].tinfo_t = FakeTinfo
            stubs["ida_typeinf"].get_idati = lambda: None
            stubs["ida_typeinf"].get_ordinal_limit = lambda: total_types + 1
            stubs["ida_typeinf"].get_numbered_type_name = (
                lambda _til, ordinal: (
                    f"TargetType_{ordinal:04d}"
                    if ordinal % 200 == 0
                    else f"OtherType_{ordinal:04d}"
                )
            )

            api_types = importlib.import_module("ida_pro_mcp.ida_mcp.api_types")
            res = api_types.type_query.__wrapped__(
                {"filter": "TargetType_*", "kind": "any", "offset": 0, "count": 5}
            )
            self.assertEqual(res[0]["total"], 10)
            self.assertEqual(len(res[0]["data"]), 5)
            self.assertEqual(res[0]["next_offset"], 5)
            # Only the 5 paged rows should allocate tinfo_t; zero get_udt_details calls!
            self.assertEqual(tinfo_allocs, 5)
            self.assertEqual(udt_details_calls, 0)
            self.assertEqual(res[0]["data"][0]["kind"], "union")


# ============================================================================
# Solution 8: Stored IDB Hashes with Cached Disk Fallback
# ============================================================================


class StoredIdbHashesTests(unittest.TestCase):
    def test_stored_idb_hashes_perform_zero_disk_opens_even_if_file_missing(self):
        payload = b"STORED-IDB-HASH-TEST-PAYLOAD"
        md5_bytes = hashlib.md5(payload).digest()
        sha256_bytes = hashlib.sha256(payload).digest()
        crc_int = zlib.crc32(payload) & 0xFFFFFFFF
        size_int = len(payload)

        with _mocked_ida_env() as stubs:
            stubs["idc"].get_idb_path = lambda: "/nonexistent/sample.i64"
            stubs["ida_nalt"].get_input_file_path = lambda: "/nonexistent/deleted.bin"
            stubs["ida_nalt"].get_root_filename = lambda: "deleted.bin"
            stubs["ida_nalt"].retrieve_input_file_md5 = lambda: md5_bytes
            stubs["ida_nalt"].retrieve_input_file_sha256 = lambda: sha256_bytes
            stubs["ida_nalt"].retrieve_input_file_crc32 = lambda: crc_int
            stubs["ida_nalt"].retrieve_input_file_size = lambda: size_int
            stubs["idaapi"].get_imagebase = lambda: 0x400000
            stubs["ida_ida"].inf_get_min_ea = lambda: 0x400000
            stubs["ida_ida"].inf_get_max_ea = lambda: 0x401000
            stubs["ida_ida"].inf_get_omin_ea = lambda: 0x400000
            stubs["ida_ida"].inf_get_omax_ea = lambda: 0x401000
            stubs["ida_ida"].inf_is_64bit = lambda: True
            stubs["idautils"].peutils_t = lambda: types.SimpleNamespace(header=lambda: b"")

            open_calls = 0
            orig_open = builtins.open

            def counting_open(*args, **kwargs):
                nonlocal open_calls
                open_calls += 1
                return orig_open(*args, **kwargs)

            api_res = importlib.import_module("ida_pro_mcp.ida_mcp.api_resources")
            api_survey = importlib.import_module("ida_pro_mcp.ida_mcp.api_survey")

            builtins.open = counting_open
            try:
                meta = api_res.idb_metadata_resource.__wrapped__()
                survey = api_survey._build_metadata()
            finally:
                builtins.open = orig_open

            self.assertEqual(open_calls, 0)
            self.assertEqual(meta["md5"], md5_bytes.hex())
            self.assertEqual(meta["sha256"], sha256_bytes.hex())
            self.assertEqual(meta["crc32"], hex(crc_int))
            self.assertEqual(meta["filesize"], hex(size_int))
            self.assertEqual(survey["md5"], md5_bytes.hex())
            self.assertEqual(survey["sha256"], sha256_bytes.hex())

    def test_disk_fallback_is_cached_and_invalidated(self):
        payload = b"FALLBACK-CACHE-TEST" * 100
        expected_md5 = hashlib.md5(payload).hexdigest()

        with tempfile.TemporaryDirectory() as tmpdir:
            sample = pathlib.Path(tmpdir) / "legacy.bin"
            sample.write_bytes(payload)

            with _mocked_ida_env() as stubs:
                stubs["idc"].get_idb_path = lambda: str(sample) + ".idb"
                stubs["ida_nalt"].get_input_file_path = lambda: str(sample)
                stubs["ida_nalt"].get_root_filename = lambda: "legacy.bin"
                stubs["idaapi"].get_imagebase = lambda: 0x400000
                stubs["ida_ida"].inf_get_min_ea = lambda: 0x400000
                stubs["ida_ida"].inf_get_max_ea = lambda: 0x401000
                stubs["ida_ida"].inf_get_omin_ea = lambda: 0x400000
                stubs["ida_ida"].inf_get_omax_ea = lambda: 0x401000
                stubs["ida_ida"].inf_is_64bit = lambda: True
                stubs["idautils"].peutils_t = lambda: types.SimpleNamespace(header=lambda: b"")

                api_res = importlib.import_module("ida_pro_mcp.ida_mcp.api_resources")
                api_survey = importlib.import_module("ida_pro_mcp.ida_mcp.api_survey")
                api_core = importlib.import_module("ida_pro_mcp.ida_mcp.api_core")
                api_core.invalidate_strings_cache()

                open_calls = 0
                orig_open = builtins.open

                def counting_open(file, *args, **kwargs):
                    nonlocal open_calls
                    if str(file) == str(sample):
                        open_calls += 1
                    return orig_open(file, *args, **kwargs)

                builtins.open = counting_open
                try:
                    m1 = api_res.idb_metadata_resource.__wrapped__()
                    m2 = api_survey._build_metadata()
                    self.assertEqual(m1["md5"], expected_md5)
                    self.assertEqual(m2["md5"], expected_md5)
                    self.assertEqual(open_calls, 1)

                    # Invalidation triggers a fresh read
                    api_core.invalidate_strings_cache()
                    m3 = api_res.idb_metadata_resource.__wrapped__()
                    self.assertEqual(m3["md5"], expected_md5)
                    self.assertEqual(open_calls, 2)
                finally:
                    builtins.open = orig_open


# ============================================================================
# Solution 9: analyze_batch Single-Pass scan_function_body
# ============================================================================


class AnalyzeBatchSinglePassTests(unittest.TestCase):
    def test_analyze_batch_runs_single_pass_and_handles_disasm_limits(self):
        with _mocked_ida_env() as stubs:
            func_items_calls = 0
            decode_calls = 0
            get_name_calls = 0

            insns = [0x401000, 0x401004, 0x401008, 0x40100C]
            callee_target = 0x402000
            str_target = 0x403000

            class FakeOp:
                def __init__(self, op_type=0, value=0):
                    self.type = op_type
                    self.value = value

            class FakeInsn:
                def __init__(self):
                    self.itype = 0
                    self.ops = []

            stubs["idaapi"].NN_call = 10
            stubs["idaapi"].NN_callfi = 11
            stubs["idaapi"].NN_callni = 12
            stubs["idaapi"].o_mem = 2
            stubs["idaapi"].o_near = 7
            stubs["idaapi"].o_far = 6
            stubs["idaapi"].o_imm = 5
            stubs["idaapi"].o_void = 0
            stubs["idaapi"].insn_t = FakeInsn
            stubs["idaapi"].get_func = lambda ea: (
                types.SimpleNamespace(start_ea=0x401000, end_ea=0x401010)
                if ea in (0x401000, callee_target)
                else None
            )
            stubs["ida_funcs"].get_func_name = lambda ea: f"sub_{ea:x}"
            stubs["ida_nalt"].STRTYPE_C = 0
            stubs["ida_nalt"].get_str_type = (
                lambda ea: 0 if ea == str_target else -1
            )
            stubs["idc"].get_strlit_contents = (
                lambda ea: b"hello" if ea == str_target else None
            )
            stubs["idc"].get_operand_type = lambda ea, _n: 7 if ea in (0x401000, 0x401008) else 0
            stubs["idc"].get_operand_value = lambda ea, _n: callee_target if ea in (0x401000, 0x401008) else 0

            def fake_get_name(ea, _flags=0):
                nonlocal get_name_calls
                get_name_calls += 1
                return "helper_fn" if ea == callee_target else ""

            stubs["idc"].get_name = fake_get_name

            def fake_func_items(_ea):
                nonlocal func_items_calls
                func_items_calls += 1
                return iter(insns)

            stubs["idautils"].FuncItems = fake_func_items
            stubs["idautils"].DataRefsFrom = lambda ea: [str_target] if ea == 0x401004 else []
            stubs["idautils"].XrefsFrom = lambda *_args, **_kwargs: (_ for _ in ()).throw(
                AssertionError("XrefsFrom should not be called by scan_function_body")
            )

            def fake_decode(insn, ea):
                nonlocal decode_calls
                decode_calls += 1
                insn.itype = 10 if ea in (0x401000, 0x401008) else 1
                insn.ops = [FakeOp(5, 0x1234)] if ea == 0x40100C else []
                return 4

            stubs["idaapi"].decode_insn = fake_decode
            stubs["ida_lines"].generate_disasm_line = lambda ea, _f=0: f"nop ; {ea:x}"
            stubs["ida_lines"].tag_remove = lambda s: s

            api_analysis = importlib.import_module("ida_pro_mcp.ida_mcp.api_analysis")

            # Single pass with all 4 scan facets enabled and disasm capped at 2
            res = api_analysis.analyze_batch.__wrapped__(
                {
                    "addr": "0x401000",
                    "include_decompile": False,
                    "include_xrefs": False,
                    "include_callers": False,
                    "include_basic_blocks": False,
                    "include_proto": False,
                    "include_disasm": True,
                    "max_disasm_insns": 2,
                    "include_callees": True,
                    "include_strings": True,
                    "include_constants": True,
                }
            )
            analysis = res[0]["analysis"]
            self.assertEqual(func_items_calls, 1)
            self.assertEqual(decode_calls, 4)
            self.assertEqual(get_name_calls, 1)  # deduplicated callee target
            self.assertEqual(analysis["disasm"]["instruction_count"], 2)
            self.assertTrue(analysis["disasm"]["truncated"])
            self.assertEqual(analysis["callee_count"], 1)
            self.assertEqual(analysis["string_ref_count"], 1)
            self.assertEqual(analysis["constant_count"], 1)

            # max_disasm_insns=0 on non-empty function -> empty lines, truncated=True
            func_items_calls = 0
            res_zero = api_analysis.analyze_batch.__wrapped__(
                {
                    "addr": "0x401000",
                    "include_decompile": False,
                    "include_xrefs": False,
                    "include_callers": False,
                    "include_basic_blocks": False,
                    "include_proto": False,
                    "include_disasm": True,
                    "max_disasm_insns": 0,
                    "include_callees": False,
                    "include_strings": False,
                    "include_constants": False,
                }
            )
            self.assertEqual(func_items_calls, 1)
            self.assertEqual(res_zero[0]["analysis"]["disasm"]["lines"], [])
            self.assertTrue(res_zero[0]["analysis"]["disasm"]["truncated"])

            # All four scan flags False -> zero FuncItems walks
            func_items_calls = 0
            api_analysis.analyze_batch.__wrapped__(
                {
                    "addr": "0x401000",
                    "include_decompile": False,
                    "include_xrefs": False,
                    "include_callers": False,
                    "include_basic_blocks": False,
                    "include_proto": False,
                    "include_disasm": False,
                    "include_callees": False,
                    "include_strings": False,
                    "include_constants": False,
                }
            )
            self.assertEqual(func_items_calls, 0)


class BoundedOrdinalScanAndResourceHydrationTests(unittest.TestCase):
    def test_search_structs_types_and_structs_resources_bound_tinfo_allocations(self):
        with _mocked_ida_env() as stubs:
            total_types = 1000
            tinfo_allocs = 0

            class FakeUdtData:
                def __init__(self):
                    self.is_union = False

                def size(self):
                    return 2

            class FakeTinfo:
                def __init__(self):
                    nonlocal tinfo_allocs
                    tinfo_allocs += 1
                    self._ord = 0

                def get_numbered_type(self, _til, ordinal):
                    if 1 <= ordinal <= total_types:
                        self._ord = ordinal
                        return True
                    return False

                def get_type_name(self):
                    return (
                        f"MatchStruct_{self._ord:04d}"
                        if self._ord % 250 == 0
                        else f"OtherStruct_{self._ord:04d}"
                    )

                def is_udt(self):
                    return True

                def get_udt_details(self, udt):
                    udt.is_union = (self._ord % 2 == 0)
                    return True

                def get_size(self):
                    return 16

                def __str__(self):
                    return f"struct {self.get_type_name()}"

            stubs["ida_typeinf"].tinfo_t = FakeTinfo
            stubs["ida_typeinf"].udt_type_data_t = FakeUdtData
            stubs["ida_typeinf"].get_idati = lambda: None
            stubs["ida_typeinf"].get_ordinal_limit = lambda *_args: total_types + 1
            stubs["ida_typeinf"].get_numbered_type_name = (
                lambda _til, ordinal: (
                    f"MatchStruct_{ordinal:04d}"
                    if ordinal % 250 == 0
                    else f"OtherStruct_{ordinal:04d}"
                )
            )

            api_types = importlib.import_module("ida_pro_mcp.ida_mcp.api_types")
            api_resources = importlib.import_module("ida_pro_mcp.ida_mcp.api_resources")

            # 1. search_structs only allocates tinfo_t for the 4 name-matching ordinals
            tinfo_allocs = 0
            found = api_types.search_structs.__wrapped__("matchstruct_")
            self.assertEqual(len(found), 4)
            self.assertEqual(tinfo_allocs, 4)

            # 2. types_resource hydrates at most _MAX_RESOURCE_TYPES (200) tinfo_t objects
            tinfo_allocs = 0
            types_res = api_resources.types_resource.__wrapped__()
            self.assertEqual(len(types_res["types"]), api_resources._MAX_RESOURCE_TYPES)
            self.assertEqual(types_res["total"], total_types)
            self.assertTrue(types_res["truncated"])
            self.assertEqual(tinfo_allocs, api_resources._MAX_RESOURCE_TYPES)

            # 3. structs_resource stops after _MAX_RESOURCE_STRUCTS + 1 (201) UDTs
            tinfo_allocs = 0
            structs_res = api_resources.structs_resource.__wrapped__()
            self.assertEqual(len(structs_res["structs"]), api_resources._MAX_RESOURCE_STRUCTS)
            self.assertEqual(structs_res["total"], api_resources._MAX_RESOURCE_STRUCTS + 1)
            self.assertFalse(structs_res["total_is_exact"])
            self.assertTrue(structs_res["truncated"])
            self.assertEqual(tinfo_allocs, api_resources._MAX_RESOURCE_STRUCTS + 1)

            # 4. Fallback without get_numbered_type_name still works cleanly
            delattr(stubs["ida_typeinf"], "get_numbered_type_name")
            stubs["ida_typeinf"].get_ordinal_limit = lambda *_args: 11  # 10 types
            small_structs = api_resources.structs_resource.__wrapped__()
            self.assertEqual(len(small_structs["structs"]), 10)
            self.assertEqual(small_structs["total"], 10)
            self.assertTrue(small_structs["total_is_exact"])
            self.assertFalse(small_structs["truncated"])


if __name__ == "__main__":
    unittest.main()
