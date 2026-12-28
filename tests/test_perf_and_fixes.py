"""Unit tests covering performance optimizations and bug fixes in PR branch."""

import hashlib
import importlib
import os
import pathlib
import re
import sys
import tempfile
import threading
import types
import unittest
import zlib
from contextlib import contextmanager

_REPO_SRC = pathlib.Path(__file__).resolve().parents[1] / "src"


def _make_ida_stubs(overrides: dict[str, types.ModuleType] | None = None) -> dict[str, types.ModuleType]:
    """Build minimal fake IDA Pro modules so ida_mcp submodules import offline."""
    names = (
        "idaapi",
        "idautils",
        "idc",
        "ida_allins",
        "ida_auto",
        "ida_bitrange",
        "ida_bytes",
        "ida_dbg",
        "ida_dirtree",
        "ida_diskio",
        "ida_entry",
        "ida_enum",
        "ida_expr",
        "ida_fixup",
        "ida_fpro",
        "ida_frame",
        "ida_funcs",
        "ida_gdl",
        "ida_graph",
        "ida_hexrays",
        "ida_ida",
        "ida_idaapi",
        "ida_idd",
        "ida_idp",
        "ida_ieee",
        "ida_kernwin",
        "ida_libfuncs",
        "ida_lines",
        "ida_loader",
        "ida_merge",
        "ida_mergemod",
        "ida_moves",
        "ida_nalt",
        "ida_name",
        "ida_netnode",
        "ida_offset",
        "ida_pro",
        "ida_problems",
        "ida_range",
        "ida_regfinder",
        "ida_registry",
        "ida_search",
        "ida_segment",
        "ida_segregs",
        "ida_srclang",
        "ida_strlist",
        "ida_struct",
        "ida_tryblks",
        "ida_typeinf",
        "ida_ua",
        "ida_undo",
        "ida_xref",
    )
    stubs = {name: types.ModuleType(name) for name in names}

    # Common attributes expected at import time by ida_mcp modules.
    stubs["idaapi"].BADADDR = 0xFFFFFFFFFFFFFFFF
    stubs["idaapi"].SDK_VERSION = 900
    stubs["idaapi"].o_void = 0
    stubs["idaapi"].o_reg = 1
    stubs["idaapi"].o_mem = 2
    stubs["idaapi"].o_phrase = 3
    stubs["idaapi"].o_displ = 4
    stubs["idaapi"].o_imm = 5
    stubs["idaapi"].o_far = 6
    stubs["idaapi"].o_near = 7
    stubs["idaapi"].o_idpspec0 = 8
    stubs["idaapi"].o_idpspec1 = 9
    stubs["idaapi"].o_idpspec2 = 10
    stubs["idaapi"].o_idpspec3 = 11
    stubs["idaapi"].o_idpspec4 = 12
    stubs["idaapi"].o_idpspec5 = 13
    stubs["idaapi"].insn_t = type("insn_t", (), {"itype": 0, "ops": ()})
    stubs["ida_ua"].insn_t = stubs["idaapi"].insn_t
    stubs["ida_dbg"].bpt_t = type("bpt_t", (), {})
    stubs["ida_hexrays"].cfunc_t = type("cfunc_t", (), {})
    stubs["ida_hexrays"].lvar_saved_info_t = type("lvar_saved_info_t", (), {})
    stubs["ida_idd"].regval_t = type("regval_t", (), {})
    stubs["ida_idd"].regvals_t = type("regvals_t", (), {})
    stubs["ida_kernwin"].simpleline_t = type("simpleline_t", (), {})
    stubs["ida_typeinf"].til_t = type("til_t", (), {})
    stubs["ida_typeinf"].udm_t = type("udm_t", (), {})
    stubs["ida_xref"].xrefblk_t = type("xrefblk_t", (), {})
    stubs["ida_xref"].XREF_FAR = 1
    stubs["idautils"].DataRefsFrom = lambda _ea: ()
    stubs["idaapi"].NN_call = 16
    stubs["idaapi"].NN_callfi = 17
    stubs["idaapi"].NN_callni = 18
    stubs["idaapi"].ITP_SEMI = 0
    stubs["idaapi"].ITP_COLON = 2
    stubs["idaapi"].BWN_PSEUDOCODE = 48
    stubs["idaapi"].SEGPERM_EXEC = 1

    stubs["idaapi"].get_kernel_version = lambda: "9.0"
    stubs["ida_pro"].IDA_SDK_VERSION = 900
    stubs["ida_pro"].get_inf_version = lambda: "9.0"

    class _DefaultNetnode:
        def __init__(self, _name="", _idx=0, _create=False):
            pass

        def getblob(self, _idx, _tag):
            return None

        def setblob(self, _blob, _idx, _tag):
            pass

        def altval(self, _idx):
            return 0

        def altset(self, _idx, _val):
            pass

    stubs["ida_netnode"].netnode = _DefaultNetnode
    stubs["ida_nalt"].get_input_file_path = lambda: ""
    stubs["ida_loader"].get_path = lambda _t: ""

    stubs["ida_lines"].SCOLOR_REGCMT = "\x01"
    stubs["ida_lines"].SCOLOR_RPTCMT = "\x02"
    stubs["ida_lines"].SCOLOR_AUTOCMT = "\x03"
    stubs["ida_lines"].SCOLOR_COLLAPSED = "\x04"
    stubs["ida_lines"].COLOR_ON = "\x01"
    stubs["ida_lines"].tag_remove = lambda s: s

    stubs["ida_nalt"].STRTYPE_C = 0
    stubs["ida_dbg"].DBG_Hooks = type("DBG_Hooks", (), {})
    stubs["ida_idp"].IDB_Hooks = type("IDB_Hooks", (), {"hook": lambda self: False, "unhook": lambda self: True})
    stubs["ida_hexrays"].DECOMP_WARNINGS = 0
    stubs["ida_hexrays"].user_lvar_modifier_t = type("user_lvar_modifier_t", (), {})
    stubs["ida_kernwin"].execute_sync = lambda fn, flags: fn()
    stubs["ida_kernwin"].MFF_READ = 0
    stubs["ida_kernwin"].MFF_WRITE = 1
    stubs["ida_kernwin"].MFF_NOWAIT = 2
    stubs["ida_kernwin"].user_cancelled = lambda: False
    stubs["ida_kernwin"].clr_cancelled = lambda: None
    stubs["ida_kernwin"].set_cancelled = lambda: None
    stubs["idaapi"].execute_sync = lambda fn, flags: fn()
    stubs["idaapi"].MFF_READ = 0
    stubs["idaapi"].MFF_WRITE = 1
    stubs["idaapi"].MFF_NOWAIT = 2
    stubs["idc"].batch = lambda _v: 0

    stubs["ida_dirtree"].DIRTREE_FUNCS = 1
    stubs["ida_dirtree"].DTE_OK = 0
    stubs["ida_dirtree"].DTE_ALREADY_EXISTS = 1

    stubs["ida_typeinf"].TINFO_DEFINITE = 1
    stubs["ida_typeinf"].tinfo_t = type(
        "tinfo_t", (), {"get_udm": lambda self, name: (-1, None)}
    )
    stubs["ida_funcs"].func_t = type(
        "func_t",
        (),
        {"get_name": lambda self: "", "get_prototype": lambda self: ""},
    )
    stubs["ida_entry"].get_entry_qty = lambda: 0
    stubs["ida_entry"].get_entry_ordinal = lambda _idx: 0
    stubs["ida_entry"].get_entry = lambda _ord: 0
    stubs["ida_entry"].get_entry_name = lambda _ord: None
    stubs["ida_loader"].PATH_TYPE_IDB = 0
    stubs["ida_loader"].DBFL_COMP = 1
    stubs["ida_bytes"].FF_0NUMH = 0x1
    stubs["ida_bytes"].FF_0NUMD = 0x2
    stubs["ida_bytes"].FF_0CHAR = 0x3
    stubs["ida_bytes"].FF_0NUMB = 0x4
    stubs["ida_bytes"].FF_0NUMO = 0x5

    if overrides:
        stubs.update(overrides)
    return stubs


@contextmanager
def _mocked_ida_env(extra_stubs: dict[str, types.ModuleType] | None = None):
    """Install temporary IDA stubs and restore sys.modules completely on exit."""
    src_str = str(_REPO_SRC)
    added_path = False
    if src_str not in sys.path:
        sys.path.insert(0, src_str)
        added_path = True

    saved = dict(sys.modules)
    try:
        # Force clean re-import of ida_pro_mcp modules under mocks so they don't reuse
        # partially stubbed modules from elsewhere and never leak back into sys.modules.
        for key in list(sys.modules.keys()):
            if (
                key == "ida_pro_mcp"
                or key.startswith(("ida_pro_mcp.", "ida"))
                or key in ("idc", "idautils")
            ):
                sys.modules.pop(key, None)

        stubs = _make_ida_stubs(extra_stubs)
        sys.modules.update(stubs)
        yield stubs
    finally:
        trace_mod = sys.modules.get("ida_pro_mcp.ida_mcp.trace")
        if trace_mod is not None and hasattr(trace_mod, "shutdown"):
            trace_mod.shutdown()
        for key in list(sys.modules.keys()):
            if key not in saved:
                del sys.modules[key]
        sys.modules.update(saved)
        if added_path and src_str in sys.path:
            sys.path.remove(src_str)


class DiscoveryPidTests(unittest.TestCase):
    def test_is_pid_alive_rejects_invalid_and_bool(self):
        with _mocked_ida_env():
            from ida_pro_mcp.ida_mcp import discovery

            self.assertFalse(discovery.is_pid_alive(True))
            self.assertFalse(discovery.is_pid_alive(False))
            self.assertFalse(discovery.is_pid_alive(0))
            self.assertFalse(discovery.is_pid_alive(-42))
            self.assertFalse(discovery.is_pid_alive("123"))  # type: ignore[arg-type]
            self.assertTrue(discovery.is_pid_alive(os.getpid()))

    @unittest.skipUnless(sys.platform == "win32", "Windows-specific handle check")
    def test_is_pid_alive_checks_still_active_and_closes_handle(self):
        import ctypes
        from ctypes import wintypes

        with _mocked_ida_env():
            from ida_pro_mcp.ida_mcp import discovery

            closed_handles: list[int] = []

            class FakeKernel32:
                def __init__(self, open_handle: int, exit_code: int, get_exit_ok: bool = True):
                    self._open_handle = open_handle
                    self._exit_code = exit_code
                    self._get_exit_ok = get_exit_ok

                def OpenProcess(self, access, inherit, pid):
                    return self._open_handle

                def GetExitCodeProcess(self, handle, out_ptr):
                    if not self._get_exit_ok:
                        return 0
                    ptr_type = ctypes.POINTER(wintypes.DWORD)
                    ctypes.cast(out_ptr, ptr_type)[0] = self._exit_code
                    return 1

                def CloseHandle(self, handle):
                    closed_handles.append(handle)
                    return 1

            orig_windll = ctypes.windll
            try:
                fake_windll = types.SimpleNamespace(kernel32=FakeKernel32(101, 0))
                ctypes.windll = fake_windll
                self.assertFalse(discovery.is_pid_alive(99999))
                self.assertEqual(closed_handles, [101])

                closed_handles.clear()
                fake_windll.kernel32 = FakeKernel32(202, 259)
                self.assertTrue(discovery.is_pid_alive(99999))
                self.assertEqual(closed_handles, [202])

                closed_handles.clear()
                fake_windll.kernel32 = FakeKernel32(0, 259)
                self.assertFalse(discovery.is_pid_alive(99999))
                self.assertEqual(closed_handles, [])
            finally:
                ctypes.windll = orig_windll


class CompatTests(unittest.TestCase):
    def test_ida_85_imports_ida_ida(self):
        with _mocked_ida_env() as stubs:
            stubs["idaapi"].SDK_VERSION = 850
            stubs["idaapi"].get_kernel_version = lambda: "8.5"
            stubs["ida_pro"].IDA_SDK_VERSION = 850
            stubs["ida_pro"].get_inf_version = lambda: "8.5"
            stubs["ida_ida"].inf_get_min_ea = lambda: 0x1000
            stubs["ida_ida"].inf_get_max_ea = lambda: 0x2000

            compat = importlib.import_module("ida_pro_mcp.ida_mcp.compat")
            self.assertTrue(compat.IDA_GE_85)
            self.assertFalse(compat.IDA_GE_90)
            self.assertEqual(compat.inf_get_min_ea(), 0x1000)


class RpcAndHttpCacheTests(unittest.TestCase):
    def test_output_cache_lru_eviction_and_thread_safety(self):
        with _mocked_ida_env():
            from ida_pro_mcp.ida_mcp import rpc

            rpc._output_cache.clear()
            try:
                for i in range(rpc.OUTPUT_CACHE_MAX_SIZE):
                    rpc._cache_output(f"k{i}", i)

                # Touch k0 so it becomes most-recently-used; k1 becomes oldest.
                self.assertEqual(rpc.get_cached_output("k0"), 0)
                rpc._cache_output("k_new", 999)

                self.assertIsNone(rpc.get_cached_output("k1"))
                self.assertEqual(rpc.get_cached_output("k0"), 0)
                self.assertEqual(rpc.get_cached_output("k_new"), 999)

                # Concurrent hammering stays bounded and exception-free.
                errors: list[Exception] = []

                def worker(tid: int):
                    try:
                        for j in range(150):
                            key = f"t{tid}_{j}"
                            rpc._cache_output(key, j)
                            rpc.get_cached_output(key)
                    except (RuntimeError, LookupError, TypeError, ValueError) as exc:
                        errors.append(exc)

                threads = [threading.Thread(target=worker, args=(t,)) for t in range(4)]
                for th in threads:
                    th.start()
                for th in threads:
                    th.join(timeout=5)
                self.assertEqual(errors, [])
                self.assertLessEqual(len(rpc._output_cache), rpc.OUTPUT_CACHE_MAX_SIZE)
            finally:
                rpc._output_cache.clear()

    def test_cors_policy_cached_and_applied_during_setup(self):
        with _mocked_ida_env() as stubs:
            calls = {"get": 0, "set": 0}

            netnode_store: dict[str, bytes] = {}

            class FakeNetnode:
                def __init__(self, name, _idx=0, _create=False):
                    self.name = name

                def getblob(self, _idx, _tag):
                    return netnode_store.get(self.name)

                def setblob(self, blob, _idx, _tag):
                    netnode_store[self.name] = blob

            stubs["ida_netnode"].netnode = FakeNetnode

            http_mod = importlib.import_module("ida_pro_mcp.ida_mcp.http")
            api_core = importlib.import_module("ida_pro_mcp.ida_mcp.api_core")
            mainthread_mod = importlib.import_module("ida_pro_mcp.ida_mcp.mainthread")
            http_mod.invalidate_cors_policy_cache()

            entered_fetch = threading.Event()
            release_fetch = threading.Event()
            block_next_fetch = False

            def fake_get(key, default=None):
                calls["get"] += 1
                if block_next_fetch:
                    entered_fetch.set()
                    release_fetch.wait(timeout=2)
                    return "unrestricted"
                return "unrestricted" if calls["get"] == 1 else "direct"

            http_mod.config_json_get = fake_get

            class DummyServer:
                mcp_server = types.SimpleNamespace(
                    cors_allowed_origins=None,
                    cors_localhost=lambda origin: origin == "http://localhost",
                    _register_http_connection=lambda _req: None,
                    _unregister_http_connection=lambda _req: None,
                )

            errors_sent: list[tuple[int, str]] = []
            orig_setup = http_mod.McpHttpRequestHandler.setup
            orig_handle = http_mod.McpHttpRequestHandler.handle
            orig_finish = http_mod.McpHttpRequestHandler.finish
            orig_check = http_mod.McpHttpRequestHandler._check_api_request
            orig_send_error = http_mod.McpHttpRequestHandler.send_error
            pump = mainthread_mod.get_pump()
            orig_current_job = pump._current
            try:
                http_mod.McpHttpRequestHandler.setup = lambda self: None
                http_mod.McpHttpRequestHandler.handle = lambda self: None
                http_mod.McpHttpRequestHandler.finish = lambda self: None
                http_mod.McpHttpRequestHandler._check_api_request = lambda self: True
                http_mod.McpHttpRequestHandler.send_error = (
                    lambda self, code, message=None, explain=None: errors_sent.append(
                        (code, str(message))
                    )
                )

                handler = http_mod.IdaMcpHttpRequestHandler(object(), ("127.0.0.1", 1234), DummyServer())
                handler.headers = {}

                # Non-Origin requests (ping, server_health, cancel) must NOT block on IDA even during idb_open.
                pump._current = mainthread_mod._Job(lambda: None, "idb_open")
                self.assertTrue(handler._check_api_request())
                self.assertEqual(calls["get"], 0)

                # Browser Origin requests fail fast with 503 when cache is empty and pump is busy.
                handler.headers = {"Origin": "http://example.com"}
                self.assertFalse(handler._check_api_request())
                self.assertEqual(errors_sent[-1][0], 503)
                self.assertEqual(calls["get"], 0)
                pump._current = orig_current_job

                # When idle, first Origin request loads policy once; subsequent requests hit cache.
                self.assertTrue(handler._check_api_request())
                self.assertTrue(handler._check_api_request())
                self.assertEqual(DummyServer.mcp_server.cors_allowed_origins, "*")
                self.assertEqual(calls["get"], 1)

                # DB switch via invalidate_strings_cache leaves CORS invalid until next open/Origin request.
                api_core.invalidate_strings_cache()
                self.assertIsNone(http_mod._cached_cors_policy)
                self.assertTrue(handler._check_api_request())
                self.assertEqual(calls["get"], 2)
                self.assertIsNone(DummyServer.mcp_server.cors_allowed_origins)

                # Failed netnode persistence must NOT publish the requested policy.
                orig_setblob = FakeNetnode.setblob
                FakeNetnode.setblob = lambda self, _b, _i, _t: False
                try:
                    self.assertFalse(
                        http_mod._save_and_publish_cors_policy.__wrapped__(
                            DummyServer.mcp_server, "unrestricted"
                        )
                    )
                    self.assertIsNone(DummyServer.mcp_server.cors_allowed_origins)
                finally:
                    FakeNetnode.setblob = orig_setblob

                # Concurrent slow refresh reading stale "unrestricted" must not overwrite newer "direct".
                block_next_fetch = True
                refresher = threading.Thread(
                    target=handler.update_cors_policy, kwargs={"refresh": True}
                )
                refresher.start()
                self.assertTrue(entered_fetch.wait(timeout=2))
                self.assertTrue(
                    http_mod._save_and_publish_cors_policy.__wrapped__(
                        DummyServer.mcp_server, "direct"
                    )
                )
                release_fetch.set()
                refresher.join(timeout=2)
                self.assertIsNone(DummyServer.mcp_server.cors_allowed_origins)
                saved_blob = netnode_store.get("$ ida_mcp.cors_policy")
                self.assertEqual(saved_blob, b'"direct"')

                # IDP/IDB hooks update/invalidate MCP_SERVER policy on ev_newfile / ev_oldfile / closebase.
                class RecordingIdbHook:
                    def hook(self):
                        return True

                class RecordingIdpHook:
                    def hook(self):
                        return True

                stubs["ida_idp"].IDB_Hooks = RecordingIdbHook
                stubs["ida_idp"].IDP_Hooks = RecordingIdpHook
                http_mod._cors_idb_hook = None
                http_mod._cors_idp_hook = None
                http_mod._install_cors_idb_hook()
                self.assertIsNotNone(http_mod._cors_idb_hook)
                self.assertIsNotNone(http_mod._cors_idp_hook)
                block_next_fetch = False
                http_mod._cors_idp_hook.ev_newfile()
                self.assertIsNone(http_mod.MCP_SERVER.cors_allowed_origins)
                http_mod._cors_idb_hook.closebase()
                self.assertIsNone(http_mod._cached_cors_policy)

                # Mid-read IDB invalidation retries and enforces new IDB's policy.
                retry_reads = 0

                def switching_get(_key, _default=None):
                    nonlocal retry_reads
                    retry_reads += 1
                    if retry_reads == 1:
                        http_mod.invalidate_cors_policy_cache()
                        return "unrestricted"
                    return "direct"

                http_mod.invalidate_cors_policy_cache()
                http_mod.config_json_get = switching_get
                http_mod._sync_cors_policy(DummyServer.mcp_server)
                self.assertEqual(retry_reads, 2)
                self.assertIsNone(DummyServer.mcp_server.cors_allowed_origins)

                # Transient timeout / error during cold Origin lookup returns 503 instead of closing socket.
                http_mod.invalidate_cors_policy_cache()
                http_mod.config_json_get = lambda _k, _d=None: (_ for _ in ()).throw(
                    TimeoutError("pump timed out")
                )
                handler.headers = {"Origin": "http://example.com"}
                errors_sent.clear()
                self.assertFalse(handler._check_api_request())
                self.assertEqual(errors_sent[-1][0], 503)
            finally:
                pump._current = orig_current_job
                http_mod.McpHttpRequestHandler.setup = orig_setup
                http_mod.McpHttpRequestHandler.handle = orig_handle
                http_mod.McpHttpRequestHandler.finish = orig_finish
                http_mod.McpHttpRequestHandler._check_api_request = orig_check
                http_mod.McpHttpRequestHandler.send_error = orig_send_error

    def test_config_get_wcag_accessibility(self):
        with _mocked_ida_env():
            from html.parser import HTMLParser

            http_mod = importlib.import_module("ida_pro_mcp.ida_mcp.http")

            def sample_decompile():
                """Decompile function at the given address."""

            def sample_py_eval():
                """Execute arbitrary Python code inside IDA."""

            class DummyServer:
                mcp_server = types.SimpleNamespace(
                    tools=types.SimpleNamespace(
                        methods={"decompile": sample_decompile, "py_eval": sample_py_eval}
                    ),
                    _register_http_connection=lambda _req: None,
                    _unregister_http_connection=lambda _req: None,
                )

            captured: list[tuple[int, str]] = []
            orig_setup = http_mod.McpHttpRequestHandler.setup
            orig_handle = http_mod.McpHttpRequestHandler.handle
            orig_finish = http_mod.McpHttpRequestHandler.finish
            orig_get = http_mod.config_json_get
            orig_tools = http_mod.ORIGINAL_TOOLS
            orig_unsafe = http_mod.MCP_UNSAFE
            try:
                http_mod.McpHttpRequestHandler.setup = lambda self: None
                http_mod.McpHttpRequestHandler.handle = lambda self: None
                http_mod.McpHttpRequestHandler.finish = lambda self: None
                http_mod.config_json_get = lambda _k, default=None: "local"
                http_mod.ORIGINAL_TOOLS = {
                    "decompile": sample_decompile,
                    "py_eval": sample_py_eval,
                }
                http_mod.MCP_UNSAFE = {"py_eval"}

                handler = http_mod.IdaMcpHttpRequestHandler(
                    object(), ("127.0.0.1", 1234), DummyServer()
                )
                handler._send_html = lambda status, body: captured.append((status, body))
                handler._handle_config_get()
            finally:
                http_mod.McpHttpRequestHandler.setup = orig_setup
                http_mod.McpHttpRequestHandler.handle = orig_handle
                http_mod.McpHttpRequestHandler.finish = orig_finish
                http_mod.config_json_get = orig_get
                http_mod.ORIGINAL_TOOLS = orig_tools
                http_mod.MCP_UNSAFE = orig_unsafe

            self.assertEqual(len(captured), 1)
            status, html_body = captured[0]
            self.assertEqual(status, 200)
            self.assertTrue(html_body.lstrip().startswith("<!DOCTYPE html>"))

            class ConfigPageParser(HTMLParser):
                def __init__(self):
                    super().__init__()
                    self.tags: list[tuple[str, dict[str, str | None]]] = []
                    self.text_by_id: dict[str, list[str]] = {}
                    self.legend_texts: list[str] = []
                    self.legends: list[str] = []
                    self.labels_by_for: dict[str, list[str]] = {}
                    self.aria_hidden_texts: list[str] = []
                    self.visible_texts: list[str] = []
                    self.unsafe_badge_texts: list[str] = []
                    self.fieldset_tags: list[list[tuple[str, dict[str, str | None]]]] = []
                    self.tool_label_info: list[dict[str, object]] = []
                    self._stack: list[tuple[str, dict[str, str | None]]] = []
                    self._current_legend: list[str] | None = None
                    self._current_fieldset_idx: int | None = None
                    self._current_tool_label: dict[str, object] | None = None

                def handle_starttag(self, tag, attrs):
                    attr_map = dict(attrs)
                    self.tags.append((tag, attr_map))
                    self._stack.append((tag, attr_map))
                    if tag == "fieldset":
                        self.fieldset_tags.append([])
                        self._current_fieldset_idx = len(self.fieldset_tags) - 1
                    elif self._current_fieldset_idx is not None:
                        self.fieldset_tags[self._current_fieldset_idx].append(
                            (tag, attr_map)
                        )
                    if tag == "legend":
                        self._current_legend = []
                    if tag == "label" and attr_map.get("class") == "tool-option":
                        self._current_tool_label = {
                            "tool_name": None,
                            "has_unsafe_badge": False,
                            "visible_text": [],
                        }
                        self.tool_label_info.append(self._current_tool_label)
                    elif self._current_tool_label is not None:
                        if tag == "input" and "data-tool" in attr_map:
                            self._current_tool_label["tool_name"] = attr_map.get("name")
                        if tag == "span" and attr_map.get("class") == "unsafe-badge":
                            self._current_tool_label["has_unsafe_badge"] = True

                def handle_endtag(self, tag):
                    if tag == "legend" and self._current_legend is not None:
                        self.legends.append("".join(self._current_legend).strip())
                        self._current_legend = None
                    if tag == "fieldset":
                        self._current_fieldset_idx = None
                    if tag == "label" and self._current_tool_label is not None:
                        self._current_tool_label = None
                    for idx in range(len(self._stack) - 1, -1, -1):
                        if self._stack[idx][0] == tag:
                            del self._stack[idx:]
                            break

                def handle_data(self, data):
                    in_aria_hidden = any(
                        attr_map.get("aria-hidden") == "true"
                        for _, attr_map in self._stack
                    )
                    if in_aria_hidden:
                        self.aria_hidden_texts.append(data)
                    else:
                        self.visible_texts.append(data)
                        if self._current_tool_label is not None:
                            self._current_tool_label["visible_text"].append(data)
                    if any(
                        t == "span" and attr_map.get("class") == "unsafe-badge"
                        for t, attr_map in self._stack
                    ) and not in_aria_hidden:
                        self.unsafe_badge_texts.append(data)
                    if self._current_legend is not None:
                        self._current_legend.append(data)
                    for tag, attr_map in self._stack:
                        if tag == "legend":
                            self.legend_texts.append(data)
                        if tag == "label" and attr_map.get("for"):
                            self.labels_by_for.setdefault(attr_map["for"], []).append(data)
                        if attr_map.get("id"):
                            self.text_by_id.setdefault(attr_map["id"], []).append(data)

            parser = ConfigPageParser()
            parser.feed(html_body)

            # SC 3.1.1 & Landmarks: <html lang="en"> and <main>
            html_tags = [attrs for tag, attrs in parser.tags if tag == "html"]
            self.assertEqual(len(html_tags), 1)
            self.assertEqual(html_tags[0].get("lang"), "en")
            self.assertTrue(any(tag == "main" for tag, _ in parser.tags))

            # SC 1.3.1 & SC 2.1.1: <fieldset>/<legend> for API Access and Enabled Tools,
            # and inline aria-describedby descriptions (no hover tooltips)
            self.assertEqual(parser.legends, ["API Access", "Enabled Tools"])
            self.assertEqual(len(parser.fieldset_tags), 2)
            enabled_tools_tags = parser.fieldset_tags[1]
            # Export link, quick-select buttons, and tool checkboxes live inside Enabled Tools <fieldset>
            self.assertTrue(
                any(
                    tag == "a" and attrs.get("href") == "/profile.txt"
                    for tag, attrs in enabled_tools_tags
                )
            )
            self.assertEqual(
                {
                    attrs.get("name")
                    for tag, attrs in enabled_tools_tags
                    if tag == "input"
                    and attrs.get("type") == "checkbox"
                    and "data-tool" in attrs
                },
                {"decompile", "py_eval"},
            )
            self.assertEqual(
                sum(
                    1
                    for tag, attrs in enabled_tools_tags
                    if tag == "button" and attrs.get("type") == "button"
                ),
                6,
            )
            # Save submit buttons stay outside </fieldset>
            self.assertFalse(
                any(
                    tag == "input" and attrs.get("type") == "submit"
                    for fs in parser.fieldset_tags
                    for tag, attrs in fs
                )
            )
            self.assertFalse(
                any(
                    tag == "span" and (attrs.get("class") == "tooltip" or "title" in attrs)
                    for tag, attrs in parser.tags
                )
            )
            cors_radios = [
                attrs
                for tag, attrs in parser.tags
                if tag == "input"
                and attrs.get("type") == "radio"
                and attrs.get("name") == "cors_policy"
            ]
            self.assertEqual(
                {r.get("value") for r in cors_radios},
                {"unrestricted", "local", "direct"},
            )
            for radio in cors_radios:
                radio_id = radio.get("id")
                desc_id = radio.get("aria-describedby")
                self.assertTrue(radio_id)
                self.assertTrue(desc_id)
                self.assertIn(radio_id, parser.labels_by_for)
                self.assertTrue("".join(parser.text_by_id.get(desc_id, [])).strip())
                if radio.get("value") == "local":
                    self.assertIn("checked", radio)

            # SC 1.1.1 & SC 1.3.1: Decorative emojis are aria-hidden; unsafe tools have explicit Unsafe badge
            hidden_joined = "".join(parser.aria_hidden_texts)
            visible_joined = "".join(parser.visible_texts)
            for emoji in ("⛔", "🏠", "🔒", "⚠️"):
                self.assertIn(emoji, hidden_joined)
                self.assertNotIn(emoji, visible_joined)
            self.assertEqual(len(parser.tool_label_info), 2)
            by_tool = {entry["tool_name"]: entry for entry in parser.tool_label_info}
            self.assertTrue(by_tool["py_eval"]["has_unsafe_badge"])
            self.assertIn("Unsafe", "".join(by_tool["py_eval"]["visible_text"]))
            self.assertFalse(by_tool["decompile"]["has_unsafe_badge"])
            self.assertNotIn("Unsafe", "".join(by_tool["decompile"]["visible_text"]))

            # SC 4.1.2: Quick-select controls are native <button type="button">, never <a href="#">
            self.assertFalse(
                any(tag == "a" and attrs.get("href") == "#" for tag, attrs in parser.tags)
            )
            quick_buttons = [
                attrs
                for tag, attrs in parser.tags
                if tag == "button" and attrs.get("type") == "button"
            ]
            # Rendered both above and below the tools list (3 actions x 2 toolbars = 6 buttons)
            self.assertEqual(len(quick_buttons), 6)
            onclicks = {b.get("onclick") for b in quick_buttons}
            self.assertEqual(
                onclicks,
                {"setTools('all')", "setTools('none')", "setTools('disable-unsafe')"},
            )

            # SC 3.3.2 & SC 4.1.2: Profile textarea has explicit <label> and aria-describedby instructions
            textareas = [
                attrs
                for tag, attrs in parser.tags
                if tag == "textarea" and attrs.get("name") == "profile_text"
            ]
            self.assertEqual(len(textareas), 1)
            ta = textareas[0]
            self.assertEqual(ta.get("id"), "profile-text")
            self.assertEqual(
                "".join(parser.labels_by_for.get("profile-text", [])).strip(),
                "Profile contents",
            )
            help_id = ta.get("aria-describedby")
            self.assertTrue(help_id)
            self.assertIn(
                "Paste profile contents",
                "".join(parser.text_by_id.get(help_id, [])),
            )

            # SC 1.4.3, SC 1.4.11 & SC 2.4.7: Contrast tokens, color-scheme, forced-colors border, and :focus-visible
            for expected_css in (
                "color-scheme: light dark;",
                "--secondary-border: #6e7781;",
                "--secondary-border: #8c959f;",
                "--unsafe-text: #8a3c00;",
                "--unsafe-bg: #fff4e5;",
                "--unsafe-border: #b25e09;",
                "--unsafe-text: #ffd199;",
                "--unsafe-bg: #3d2600;",
                "--unsafe-border: #d9822b;",
                "border: 1px solid transparent;",
                "#7cc4ff",
                "#b8a4ff",
                "#0052cc",
                "#242424",
                "--input-border: #767676",
                ":focus-visible",
            ):
                self.assertIn(expected_css, html_body)
            def luminance(color):
                rgb = [int(color[i:i + 2], 16) / 255 for i in (0, 2, 4)]
                linear = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
                return sum(channel * weight for channel, weight in zip(linear, (0.2126, 0.7152, 0.0722)))

            palettes = re.findall(r"(?:^|\n)\s*:root\s*\{([^}]+)\}", html_body)
            self.assertEqual(len(palettes), 2)
            for palette in palettes:
                tokens = dict(re.findall(r"--([\w-]+): #([0-9a-f]{6});", palette))
                for foreground, background, minimum in (
                    ("unsafe-text", "unsafe-bg", 4.5),
                    ("unsafe-border", "unsafe-bg", 3.0),
                    ("secondary-border", "secondary-bg", 3.0),
                    ("btn-bg", "bg", 3.0),
                    ("btn-hover", "bg", 3.0),
                    ("btn-text", "btn-bg", 4.5),
                    ("btn-text", "btn-hover", 4.5),
                ):
                    dark, light = sorted((luminance(tokens[foreground]), luminance(tokens[background])))
                    self.assertGreaterEqual((light + 0.05) / (dark + 0.05), minimum)

            self.assertRegex(html_body, r"textarea::placeholder\s*\{\s*color: var\(--muted\);")
            self.assertRegex(
                html_body,
                r'input\[type="submit"\]\s*\{[^}]*border:\s*1px solid transparent;',
            )
            self.assertRegex(
                html_body,
                r"(?:^|\n)fieldset\s*\{[^}]*min-width:\s*0;",
            )

            # Form contract preserved for POST /config
            forms = [attrs for tag, attrs in parser.tags if tag == "form"]
            self.assertEqual(len(forms), 1)
            self.assertEqual(forms[0].get("method"), "post")
            self.assertEqual(forms[0].get("action"), "/config")
            tool_checkboxes = [
                attrs
                for tag, attrs in parser.tags
                if tag == "input" and attrs.get("type") == "checkbox" and "data-tool" in attrs
            ]
            self.assertEqual({cb.get("name") for cb in tool_checkboxes}, {"decompile", "py_eval"})
            self.assertTrue(
                any(
                    tag == "input"
                    and attrs.get("type") == "submit"
                    and attrs.get("name") == "apply_profile"
                    for tag, attrs in parser.tags
                )
            )


class HashingAndSurveyTests(unittest.TestCase):
    def test_chunked_file_hashing_matches_full_hashes(self):
        payload = (b"IDA-MCP-CHUNK-TEST" * 100_000)  # > 1.8 MB (> 1 MB chunk size)
        expected_md5 = hashlib.md5(payload).hexdigest()
        expected_sha256 = hashlib.sha256(payload).hexdigest()
        expected_crc32 = hex(zlib.crc32(payload) & 0xFFFFFFFF)
        expected_size = hex(len(payload))

        with tempfile.TemporaryDirectory() as tmpdir:
            sample = pathlib.Path(tmpdir) / "sample.bin"
            sample.write_bytes(payload)

            with _mocked_ida_env() as stubs:
                stubs["idc"].get_idb_path = lambda: str(sample) + ".idb"
                stubs["ida_nalt"].get_input_file_path = lambda: str(sample)
                stubs["ida_nalt"].get_root_filename = lambda: "sample.bin"
                stubs["ida_loader"].get_path = lambda _t: str(sample) + ".idb"
                stubs["idaapi"].get_imagebase = lambda: 0x400000
                stubs["ida_ida"].inf_get_procname = lambda: "metapc"
                stubs["ida_ida"].inf_is_64bit = lambda: True
                stubs["ida_ida"].inf_is_32bit_exactly = lambda: False
                stubs["ida_ida"].inf_get_min_ea = lambda: 0x400000
                stubs["ida_ida"].inf_get_max_ea = lambda: 0x401000
                stubs["ida_ida"].inf_get_omin_ea = lambda: 0x400000
                stubs["ida_ida"].inf_get_omax_ea = lambda: 0x401000
                stubs["ida_ida"].inf_is_be = lambda: False
                stubs["ida_segment"].get_segm_qty = lambda: 0
                stubs["idautils"].Segments = list
                stubs["idautils"].Functions = list
                stubs["idautils"].Entries = list
                stubs["idautils"].peutils_t = lambda: types.SimpleNamespace(header=lambda: b"")

                api_res = importlib.import_module("ida_pro_mcp.ida_mcp.api_resources")
                meta_res = api_res.idb_metadata_resource.__wrapped__()
                self.assertEqual(meta_res["md5"], expected_md5)
                self.assertEqual(meta_res["sha256"], expected_sha256)
                self.assertEqual(meta_res["crc32"], expected_crc32)
                self.assertEqual(meta_res["filesize"], expected_size)

                api_survey = importlib.import_module("ida_pro_mcp.ida_mcp.api_survey")
                survey_meta = api_survey._build_metadata()
                self.assertEqual(survey_meta["md5"], expected_md5)
                self.assertEqual(survey_meta["sha256"], expected_sha256)

    def test_interesting_functions_streams_xrefs_generator(self):
        with _mocked_ida_env() as stubs:
            stubs["idaapi"].FUNC_LIB = 1
            stubs["idaapi"].FUNC_THUNK = 2
            stubs["idaapi"].fl_CF = 17
            stubs["idaapi"].fl_CN = 19
            stubs["idaapi"].get_func = lambda ea: types.SimpleNamespace(
                start_ea=ea, end_ea=ea + 0x20, flags=0, size=lambda: 0x20
            )
            stubs["idaapi"].get_func_name = lambda ea: f"sub_{ea:x}"
            stubs["idc"].get_name = lambda ea, _flags=0: f"sub_{ea:x}"
            stubs["idautils"].Functions = lambda: [0x1000]
            stubs["idautils"].FuncItems = lambda ea: [ea]
            stubs["idautils"].XrefsFrom = lambda _ea, _f=0: iter(())
            stubs["ida_nalt"].get_str_type = lambda _ea: -1

            xref_iter_calls = 0

            def fake_xrefs_to(_ea, _flags=0):
                nonlocal xref_iter_calls
                xref_iter_calls += 1
                yield types.SimpleNamespace(frm=0x2000)
                yield types.SimpleNamespace(frm=0x3000)

            stubs["idautils"].XrefsTo = fake_xrefs_to
            api_survey = importlib.import_module("ida_pro_mcp.ida_mcp.api_survey")
            found = api_survey._build_interesting_functions([0x1000], False)
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0]["xref_count"], 2)
            self.assertEqual(xref_iter_calls, 1)


class UtilsAndPythonTests(unittest.TestCase):
    def test_utils_reuse_and_caching(self):
        with _mocked_ida_env() as stubs:
            insn_inits = 0
            ctree_inits = 0

            class FakeInsn:
                def __init__(self):
                    nonlocal insn_inits
                    insn_inits += 1
                    self.itype = 0
                    self.ops = []

            class FakeCtreeItem:
                def __init__(self):
                    nonlocal ctree_inits
                    ctree_inits += 1

                def dstr(self):
                    return "0x401000: return 0"

            stubs["idaapi"].insn_t = FakeInsn
            stubs["ida_hexrays"].ctree_item_t = FakeCtreeItem
            stubs["ida_hexrays"].init_hexrays_plugin = lambda: True

            def fake_decode(insn, ea):
                if ea == 0x1000:
                    insn.itype = stubs["idaapi"].NN_call
                    insn.ops = [types.SimpleNamespace(type=stubs["idaapi"].o_imm, value=0x1234)]
                    return 2
                # Decode failure must NOT trigger NN_call from stale insn.itype
                return 0

            stubs["idaapi"].decode_insn = fake_decode
            stubs["idaapi"].get_func = lambda ea: types.SimpleNamespace(start_ea=0x1000, end_ea=0x1010)
            stubs["ida_funcs"].get_func_name = lambda _ea: "f_test"
            stubs["idaapi"].getseg = lambda _ea: None
            stubs["idc"].find_func_end = lambda _ea: 0x1008
            stubs["idc"].next_head = lambda ea, _end: ea + 4
            stubs["idc"].get_operand_type = lambda _ea, _n: stubs["idaapi"].o_near if _n == 0 else stubs["idaapi"].o_void
            stubs["idc"].get_operand_value = lambda _ea, _n: 0x2000
            stubs["idc"].get_name = lambda ea: "callee_fn" if ea == 0x2000 else None
            stubs["idc"].print_insn_mnem = lambda _ea: "nop"
            stubs["idc"].print_operand = lambda _ea, _n: ""
            stubs["idautils"].FuncItems = lambda _ea: [0x1000, 0x1004]
            stubs["idautils"].CodeRefsTo = lambda _ea, _f=0: [0x1000, 0x1004]

            str_type_calls = 0
            str_content_calls = 0

            def fake_str_type(ea):
                nonlocal str_type_calls
                str_type_calls += 1
                return 0 if ea == 0x5000 else -1

            def fake_str_content(ea):
                nonlocal str_content_calls
                str_content_calls += 1
                return b"hello" if ea == 0x5000 else None

            stubs["ida_nalt"].get_str_type = fake_str_type
            stubs["idc"].get_strlit_contents = fake_str_content
            stubs["idautils"].DataRefsFrom = lambda _ea: [0x5000, 0x6000]
            stubs["idautils"].XrefsFrom = lambda *_args, **_kwargs: (_ for _ in ()).throw(
                AssertionError("extract_function_strings should use DataRefsFrom, not XrefsFrom")
            )

            utils = importlib.import_module("ida_pro_mcp.ida_mcp.utils")

            # pattern_filter correctness across modes (including Windows slash normalization)
            items = [{"name": "Foo_Bar"}, {"name": "baz_qux"}, {"name": "FooBaz"}]
            self.assertEqual([x["name"] for x in utils.pattern_filter(items, "foo*z", "name")], ["FooBaz"])
            self.assertEqual([x["name"] for x in utils.pattern_filter(items, "foo", "name")], ["Foo_Bar", "FooBaz"])
            self.assertEqual([x["name"] for x in utils.pattern_filter(items, "/bar$/i", "name")], ["Foo_Bar"])
            self.assertEqual(
                len(utils.pattern_filter([{"name": "\u039f\u03a3_test"}], "\u03bf\u03c2*", "name")),
                1,
            )
            if os.name == "nt":
                win_paths = [{"path": r"C:\Program Files\app\bin.exe"}]
                self.assertEqual(len(utils.pattern_filter(win_paths, "C:/Program Files/*", "path")), 1)

            # get_callees, get_callers, extract_function_constants reuse insn_t & guard decode_insn <= 0
            callees = utils.get_callees("0x1000")
            self.assertEqual(len(callees), 1)
            callers = utils.get_callers("0x2000")
            self.assertEqual(len(callers), 1)
            consts = utils.extract_function_constants(0x1000)
            self.assertEqual(consts, [{"addr": "0x1000", "value": "0x1234", "decimal": 0x1234}])
            self.assertEqual(insn_inits, 3)

            # extract_function_strings caches repeated target EAs cleanly
            strs = utils.extract_function_strings(0x1000)
            self.assertEqual(len(strs), 2)
            self.assertEqual(str_type_calls, 2)
            self.assertEqual(str_content_calls, 1)
            strs[0]["string"] = "mutated"
            self.assertEqual(strs[1]["string"], "hello")

            # get_assembly_lines list-join formatting
            asm = utils.get_assembly_lines(0x1000)
            self.assertIn("f_test (UNKNOWN @ 0x1000):\n1000  nop\n1004  nop", asm)

            # decompile_function_safe reuses ctree_item_t and skips when include_addresses=False
            fake_cfunc = types.SimpleNamespace(
                get_pseudocode=lambda: [
                    types.SimpleNamespace(line="int a;"),
                    types.SimpleNamespace(line="return 0;"),
                ],
                get_line_item=lambda *_args: True,
            )
            utils.decompile_checked = lambda _ea: fake_cfunc
            code, err = utils.decompile_function_safe(0x1000, include_addresses=False)
            self.assertIsNone(err)
            self.assertEqual(code, "int a;\nreturn 0;")
            self.assertEqual(ctree_inits, 0)
            code_addr, err_addr = utils.decompile_function_safe(0x1000, include_addresses=True)
            self.assertIsNone(err_addr)
            self.assertEqual(code_addr, "int a; /*0x401000*/\nreturn 0; /*0x401000*/")
            self.assertEqual(ctree_inits, 3)

    def test_py_eval_caches_lazy_imports_and_preserves_stdout_on_error(self):
        with _mocked_ida_env():
            api_python = importlib.import_module("ida_pro_mcp.ida_mcp.api_python")
            import builtins

            import_calls = 0
            real_import = builtins.__import__

            def counting_import(name, *args, **kwargs):
                nonlocal import_calls
                if name == "idautils" or name.startswith("ida_"):
                    import_calls += 1
                return real_import(name, *args, **kwargs)

            orig_import = builtins.__import__
            builtins.__import__ = counting_import
            try:
                api_python._CACHED_LAZY_MODULES.clear()
                api_python._PENDING_LAZY_MODULES[:] = api_python._LAZY_EXEC_MODULES
                res1 = api_python.py_eval.__wrapped__("1 + 1", new_locals=True)
                first_imports = import_calls
                res2 = api_python.py_eval.__wrapped__("2 + 2")
                self.assertEqual(res1["result"], "2")
                self.assertEqual(res2["result"], "4")
                self.assertEqual(import_calls, first_imports)

                err_res = api_python.py_eval.__wrapped__(
                    "print('before crash')\n1 / 0", new_locals=True
                )
                self.assertEqual(err_res["stdout"], "before crash\n")
                self.assertIn("ZeroDivisionError", err_res["stderr"])

                err_no_out = api_python.py_eval.__wrapped__("1 / 0", new_locals=True)
                self.assertEqual(err_no_out["stdout"], "")
                self.assertIn("ZeroDivisionError", err_no_out["stderr"])

                err_closed = api_python.py_eval.__wrapped__(
                    "import sys; sys.stdout.close(); 1 / 0", new_locals=True
                )
                self.assertEqual(err_closed["stdout"], "")
                self.assertIn("ZeroDivisionError", err_closed["stderr"])

                # Previously failed lazy imports retry once the module becomes importable.
                api_python._CACHED_LAZY_MODULES.pop("ida_enum", None)
                api_python._PENDING_LAZY_MODULES[:] = ["ida_enum"]
                saved_enum = sys.modules.pop("ida_enum", None)
                try:
                    missing = api_python.py_eval.__wrapped__(
                        "ida_enum is None", new_locals=True
                    )
                    self.assertEqual(missing["result"], "True")
                    sys.modules["ida_enum"] = saved_enum  # type: ignore[assignment]
                    restored = api_python.py_eval.__wrapped__(
                        "ida_enum is not None", new_locals=True
                    )
                    self.assertEqual(restored["result"], "True")
                finally:
                    if saved_enum is not None:
                        sys.modules["ida_enum"] = saved_enum
            finally:
                builtins.__import__ = orig_import
                api_python._CACHED_LAZY_MODULES.clear()
                api_python._PENDING_LAZY_MODULES[:] = api_python._LAZY_EXEC_MODULES


class ModifyBatchAndRefreshTests(unittest.TestCase):
    def test_set_comments_caches_cfunc_and_isolates_refresh_errors(self):
        with _mocked_ida_env() as stubs:
            init_calls = 0
            decompile_calls = 0
            eamap_calls = 0
            refresh_calls: list[int] = []
            saved_cmts: dict[int, str] = {}

            def fake_init_hexrays():
                nonlocal init_calls
                init_calls += 1
                return True

            stubs["ida_hexrays"].init_hexrays_plugin = fake_init_hexrays
            stubs["idaapi"].set_cmt = lambda _ea, _cmt, _rpt: True
            stubs["idaapi"].get_func = lambda ea: types.SimpleNamespace(
                start_ea=0x1000 if ea < 0x2000 else 0x2000
            )
            stubs["idc"].set_func_cmt = lambda ea, cmt, _rpt: saved_cmts.setdefault(ea, cmt) or True

            class FakeTreeloc:
                ea = 0
                itp = 0

            stubs["idaapi"].treeloc_t = FakeTreeloc

            class FakeCfunc:
                def __init__(self, entry_ea: int, fail_refresh: bool):
                    self.entry_ea = entry_ea
                    self._fail_refresh = fail_refresh

                def get_eamap(self):
                    nonlocal eamap_calls
                    eamap_calls += 1
                    return {
                        self.entry_ea + 4: [types.SimpleNamespace(ea=self.entry_ea + 4)]
                    }

                def has_orphan_cmts(self):
                    return False

                def del_orphan_cmts(self):
                    pass

                def set_user_cmt(self, tl, cmt):
                    saved_cmts[tl.ea] = cmt

                def save_user_cmts(self):
                    pass

                def refresh_func_ctext(self):
                    refresh_calls.append(self.entry_ea)
                    if self._fail_refresh:
                        raise RuntimeError("refresh exploded")

            cfuncs = {
                0x1000: FakeCfunc(0x1000, fail_refresh=False),
                0x2000: FakeCfunc(0x2000, fail_refresh=True),
            }

            api_modify = importlib.import_module("ida_pro_mcp.ida_mcp.api_modify")
            api_modify.parse_address = lambda s: int(s, 0)

            def fake_decompile_checked(ea: int):
                nonlocal decompile_calls
                decompile_calls += 1
                return cfuncs[0x1000 if ea < 0x2000 else 0x2000]

            lazy_refresh_calls: list[int] = []

            def fake_refresh_ctext(fn_addr: int):
                lazy_refresh_calls.append(fn_addr)
                if fn_addr == 0x2000:
                    raise RuntimeError("refresh exploded")

            api_modify.decompile_checked = fake_decompile_checked
            api_modify.refresh_decompiler_ctext = fake_refresh_ctext

            # Batch of 3 comments: two on 0x1000 (entry + body), one on 0x2000 (entry; refresh throws)
            res = api_modify.set_comments.__wrapped__(
                [
                    {"addr": "0x1000", "comment": "func1 cmt"},
                    {"addr": "0x1004", "comment": "body1 cmt"},
                    {"addr": "0x2000", "comment": "func2 cmt"},
                ]
            )
            self.assertEqual(len(res), 3)
            # Both 0x1000 and 0x2000 comments were persisted; 0x1000 has no error,
            # while 0x2000 reports isolated refresh_error without dropping batch results.
            self.assertEqual(saved_cmts[0x1000], "func1 cmt")
            self.assertEqual(saved_cmts[0x1004], "body1 cmt")
            self.assertEqual(saved_cmts[0x2000], "func2 cmt")
            self.assertEqual(res[0], {"addr": "0x1000"})
            self.assertEqual(res[1], {"addr": "0x1004"})
            self.assertNotIn("error", res[2])
            self.assertIn("refresh exploded", res[2]["refresh_error"])
            # init_hexrays cached once; only 0x1004 (body comment) decompiled; eamap once.
            self.assertEqual(init_calls, 1)
            self.assertEqual(decompile_calls, 1)
            self.assertEqual(eamap_calls, 1)
            # 0x1000 refreshed once via body comment (clearing pending lazy refresh),
            # while 0x2000 flushed via lazy refresh_decompiler_ctext without decompile.
            self.assertEqual(refresh_calls.count(0x1000), 1)
            self.assertEqual(lazy_refresh_calls, [0x2000])

            # Body comment refresh failure must report placement error (cannot verify orphan).
            res_body_fail = api_modify.set_comments.__wrapped__(
                [{"addr": "0x2004", "comment": "body2 cmt"}]
            )
            self.assertIn("error", res_body_fail[0])

            # Commenting across > _COMMENT_CFUNC_CACHE_MAX distinct function entries flushes
            # all pending refreshes via refresh_decompiler_ctext with zero decompile calls.
            seen_distinct_refresh: list[int] = []
            distinct_decompile_calls = 0
            distinct_eas = [0x10000 + i * 0x10 for i in range(10)]
            stubs["idaapi"].get_func = lambda ea: types.SimpleNamespace(start_ea=ea)

            def fail_if_decompiled(_ea):
                nonlocal distinct_decompile_calls
                distinct_decompile_calls += 1
                raise AssertionError("Function-entry comments should not call decompile_checked")

            api_modify.decompile_checked = fail_if_decompiled
            api_modify.refresh_decompiler_ctext = lambda ea: seen_distinct_refresh.append(ea)
            many_res = api_modify.set_comments.__wrapped__(
                [{"addr": hex(ea), "comment": f"c_{i}"} for i, ea in enumerate(distinct_eas)]
            )
            self.assertEqual(len(many_res), 10)
            self.assertEqual(distinct_decompile_calls, 0)
            self.assertEqual(seen_distinct_refresh, distinct_eas)

    def test_rename_batches_dirtree_and_dedupes_refresh(self):
        with _mocked_ida_env() as stubs:
            dirtree_stats = {"load": 0, "save": 0, "linked": []}

            class FakeDirtree:
                def __init__(self):
                    self.cwd = "/"

                def load(self):
                    dirtree_stats["load"] += 1
                    return True

                def isdir(self, _p):
                    return True

                def mkdir(self, _p):
                    return 0

                def getcwd(self):
                    return self.cwd

                def chdir(self, path):
                    self.cwd = path
                    return 0

                def link(self, ea):
                    dirtree_stats["linked"].append(ea)
                    return 0

                def save(self):
                    dirtree_stats["save"] += 1
                    return True

            fake_tree = FakeDirtree()
            stubs["ida_dirtree"].get_std_dirtree = lambda _kind: fake_tree
            stubs["idaapi"].get_func = lambda ea: types.SimpleNamespace(start_ea=ea & ~0xF)
            stubs["idaapi"].get_name = lambda ea: f"sub_{ea:x}"
            stubs["idaapi"].get_flags = lambda _ea: 0
            stubs["idaapi"].is_loaded = lambda _ea: True
            stubs["ida_bytes"].get_full_flags = lambda _ea: 0
            stubs["ida_name"].is_uname = lambda _name: False
            stubs["idaapi"].get_name_ea = lambda _bad, _n: stubs["idaapi"].BADADDR
            stubs["idaapi"].set_name = lambda _ea, _name, _flags=0: True
            stubs["idaapi"].SN_CHECK = 0
            stubs["ida_hexrays"].init_hexrays_plugin = lambda: True
            stubs["ida_hexrays"].rename_lvar = lambda _ea, _old, _new: True

            refresh_eas: list[int] = []

            api_modify = importlib.import_module("ida_pro_mcp.ida_mcp.api_modify")
            api_modify.parse_address = lambda s: int(s, 0)

            def fake_refresh(ea: int):
                refresh_eas.append(ea)
                if ea == 0x2000:
                    raise RuntimeError("ctext error")

            api_modify.refresh_decompiler_ctext = fake_refresh

            out = api_modify.rename.__wrapped__(
                {
                    "func": [
                        {"addr": "0x1000", "name": "fn_a"},
                        {"addr": "0x2000", "name": "fn_b"},
                    ],
                    "local": [
                        {"func_addr": "0x1000", "old": "v1", "new": "x1"},
                        {"func_addr": "0x1000", "old": "v2", "new": "x2"},
                    ],
                }
            )
            self.assertEqual(dirtree_stats["load"], 1)
            self.assertEqual(dirtree_stats["save"], 1)
            self.assertEqual(dirtree_stats["linked"], [0x1000, 0x2000])
            # 0x1000 renamed function + 2 locals -> refreshed ONCE!
            self.assertEqual(refresh_eas, [0x1000, 0x2000])
            self.assertEqual(out["func"][0]["dir"], "vibe")
            self.assertNotIn("error", out["func"][1])
            self.assertIn("ctext error", out["func"][1]["refresh_error"])
            self.assertEqual(out["summary"]["ok"], 4)
            self.assertEqual(out["summary"]["failed"], 0)

            # Dry-run previews planned /vibe/ placement without loading dirtree.
            dirtree_stats["load"] = 0
            out_dry = api_modify.rename.__wrapped__(
                {"func": [{"addr": "0x1000", "name": "fn_dry"}], "dry_run": True}
            )
            self.assertEqual(out_dry["func"][0]["dir"], "vibe")
            self.assertEqual(dirtree_stats["load"], 0)

            # Single link exception affects only that item while later links and save proceed.
            orig_link = fake_tree.link

            def flaky_link(ea):
                if ea == 0x1000:
                    raise RuntimeError("link boom")
                return orig_link(ea)

            fake_tree.link = flaky_link
            dirtree_stats["linked"].clear()
            dirtree_stats["save"] = 0
            out_link_err = api_modify.rename.__wrapped__(
                {
                    "func": [
                        {"addr": "0x1000", "name": "fn_a_fail"},
                        {"addr": "0x2000", "name": "fn_b_ok"},
                    ]
                }
            )
            self.assertIn("link boom", out_link_err["func"][0]["dir_error"])
            self.assertEqual(out_link_err["func"][1]["dir"], "vibe")
            self.assertEqual(dirtree_stats["linked"], [0x2000])
            self.assertEqual(dirtree_stats["save"], 1)

            # Dirtree exception preserves applied rename results and sets dir_error.
            fake_tree.load = lambda: (_ for _ in ()).throw(RuntimeError("dirtree crashed"))
            out_err = api_modify.rename.__wrapped__(
                {"func": [{"addr": "0x1000", "name": "fn_a2"}]}
            )
            self.assertEqual(out_err["func"][0]["name"], "fn_a2")
            self.assertIn("dirtree crashed", out_err["func"][0]["dir_error"])
            self.assertNotIn("error", out_err["func"][0])


class QueryAnalysisAndCompositeTests(unittest.TestCase):
    def test_lazy_core_queries_and_find_regex_error(self):
        with _mocked_ida_env() as stubs:
            fn_lookup_calls = 0
            tinfo_calls = 0
            seg_calls = 0

            func_addrs = [0x1000, 0x1100, 0x1200, 0x1300]
            stubs["idautils"].Functions = lambda: list(func_addrs)
            stubs["idautils"].Names = lambda: [(0x3000, "g_a"), (0x3010, "g_b"), (0x3020, "g_c")]
            stubs["idaapi"].get_func = lambda ea: (
                types.SimpleNamespace(start_ea=ea, end_ea=ea + (ea - 0x0FF0))
                if ea in func_addrs
                else None
            )

            def fake_get_func_name(ea):
                nonlocal fn_lookup_calls
                fn_lookup_calls += 1
                return f"fn_{ea:x}"

            def fake_get_tinfo(_tif, _ea):
                nonlocal tinfo_calls
                tinfo_calls += 1
                return False

            def fake_getseg(_ea):
                nonlocal seg_calls
                seg_calls += 1

            stubs["ida_funcs"].get_func_name = fake_get_func_name
            stubs["ida_nalt"].get_tinfo = fake_get_tinfo
            stubs["idaapi"].getseg = fake_getseg
            stubs["ida_segment"].get_segm_name = lambda _s: ".text"

            api_core = importlib.import_module("ida_pro_mcp.ida_mcp.api_core")
            api_core.get_function = lambda ea, raise_error=True: (
                fn_lookup_calls.__class__  # noop
                and {
                    "addr": hex(ea),
                    "name": fake_get_func_name(ea),
                    "size": hex(ea - 0x0FF0),
                }
            )

            # list_funcs unfiltered page of 1 -> only 1 get_function call instead of 4
            fn_lookup_calls = 0
            lf = api_core.list_funcs.__wrapped__({"offset": 1, "count": 1})
            self.assertEqual(len(lf[0]["data"]), 1)
            self.assertEqual(lf[0]["data"][0]["addr"], "0x1100")
            self.assertEqual(lf[0]["next_offset"], 2)
            self.assertEqual(fn_lookup_calls, 1)

            # count=0 still returns all, and multiple queries in one batch reuse func_cache.
            fn_lookup_calls = 0
            lf_all = api_core.list_funcs.__wrapped__(
                [{"offset": 0, "count": 0}, {"offset": 0, "count": 2}]
            )
            self.assertEqual(len(lf_all[0]["data"]), 4)
            self.assertEqual(len(lf_all[1]["data"]), 2)
            self.assertIsNone(lf_all[0]["next_offset"])
            self.assertEqual(fn_lookup_calls, 4)

            # Mixed unfiltered + filtered batch also calls get_function only once per function.
            fn_lookup_calls = 0
            lf_mixed = api_core.list_funcs.__wrapped__(
                [{"offset": 0, "count": 0}, {"filter": "fn_11*", "offset": 0, "count": 10}]
            )
            self.assertEqual(len(lf_mixed[0]["data"]), 4)
            self.assertEqual([x["addr"] for x in lf_mixed[1]["data"]], ["0x1100"])
            self.assertEqual(fn_lookup_calls, 4)

            # func_query without has_type calls get_tinfo ONLY on returned slice (1 instead of 4)
            tinfo_calls = 0
            fn_lookup_calls = 0
            fq = api_core.func_query.__wrapped__({"offset": 1, "count": 1, "sort_by": "addr"})
            self.assertEqual(len(fq[0]["data"]), 1)
            self.assertEqual(tinfo_calls, 1)
            self.assertEqual(fn_lookup_calls, 1)

            # entity_query respects count=0 and skips get_tinfo/segm when fields=["addr", "name"]
            tinfo_calls = 0
            seg_calls = 0
            eq = api_core.entity_query.__wrapped__(
                {"kind": "functions", "offset": 1, "count": 1, "fields": ["addr", "name"]}
            )
            self.assertEqual(eq[0]["total"], 4)
            self.assertEqual(eq[0]["data"], [{"kind": "function", "addr": "0x1100", "name": "fn_1100"}])
            self.assertEqual(tinfo_calls, 0)
            self.assertEqual(seg_calls, 0)

            eq_all = api_core.entity_query.__wrapped__({"kind": "functions", "offset": 0, "count": 0})
            self.assertEqual(len(eq_all[0]["data"]), 4)
            self.assertIsNone(eq_all[0]["next_offset"])

            # Empty / whitespace-only projection preserves full function fields (matches _apply_projection).
            eq_empty_proj = api_core.entity_query.__wrapped__(
                {"kind": "functions", "offset": 0, "count": 1, "fields": []}
            )
            self.assertIn("segment", eq_empty_proj[0]["data"][0])
            self.assertIn("has_type", eq_empty_proj[0]["data"][0])
            eq_ws_proj = api_core.entity_query.__wrapped__(
                {"kind": "functions", "offset": 0, "count": 1, "fields": ["   "]}
            )
            self.assertIn("segment", eq_ws_proj[0]["data"][0])
            self.assertIn("has_type", eq_ws_proj[0]["data"][0])

            # list_globals count=1 offset=1
            lg = api_core.list_globals.__wrapped__({"offset": 1, "count": 1})
            self.assertEqual(lg[0]["data"], [{"addr": "0x3010", "name": "g_b"}])

            # find_regex handles invalid pattern gracefully
            stubs["ida_pro"].get_inf_version = lambda: "9.0"
            bad_rx = api_core.find_regex.__wrapped__("[unclosed")
            self.assertEqual(bad_rx["n"], 0)
            self.assertEqual(bad_rx["matches"], [])
            self.assertIn("Invalid regex", bad_rx["error"])

    def test_analysis_and_composite_optimizations(self):
        with _mocked_ida_env() as stubs:
            stubs["ida_bytes"].is_mapped = lambda _ea: True
            stubs["idaapi"].get_func = lambda ea: types.SimpleNamespace(start_ea=ea, end_ea=ea + 0x10)
            stubs["idaapi"].get_func_name = lambda ea: f"fn_{ea:x}"
            stubs["ida_funcs"].get_func_name = lambda ea: f"fn_{ea:x}"
            stubs["idautils"].XrefsTo = lambda _ea, _f=0: [
                types.SimpleNamespace(frm=0x1000, iscode=True),
                types.SimpleNamespace(frm=0x1000, iscode=True),  # duplicate
                types.SimpleNamespace(frm=0x1010, iscode=True),
                types.SimpleNamespace(frm=0x1020, iscode=True),
            ]
            stubs["idautils"].XrefsFrom = lambda _ea, _f=0: []

            succ_calls = 0

            class FakeBlock:
                def __init__(self, start_ea):
                    self.start_ea = start_ea
                    self.end_ea = start_ea + 4
                    self.type = 0

                def succs(self):
                    nonlocal succ_calls
                    succ_calls += 1
                    return []

                def preds(self):
                    return []

            stubs["idaapi"].FlowChart = lambda _func: [
                FakeBlock(0x1000),
                FakeBlock(0x1004),
                FakeBlock(0x1008),
                FakeBlock(0x100C),
            ]

            api_analysis = importlib.import_module("ida_pro_mcp.ida_mcp.api_analysis")
            api_analysis.parse_address = lambda s: int(s, 0)

            get_fn_calls = 0

            def counting_get_fn(ea, raise_error=True):
                nonlocal get_fn_calls
                get_fn_calls += 1
                return {"addr": hex(ea), "name": f"fn_{ea:x}", "size": "0x10"}

            api_analysis.get_function = counting_get_fn
            xq = api_analysis.xref_query.__wrapped__(
                {"addr": "0x5000", "direction": "to", "count": 1, "offset": 1}
            )
            self.assertEqual(xq[0]["total"], 3)
            self.assertEqual(len(xq[0]["data"]), 1)
            self.assertEqual(get_fn_calls, 1)

            bb = api_analysis.basic_blocks.__wrapped__("0x1000", max_blocks=1, offset=2)
            self.assertEqual(bb[0]["total_blocks"], 4)
            self.assertEqual(bb[0]["data"] if "data" in bb[0] else bb[0]["blocks"], [{"start": "0x1008", "end": "0x100c", "size": 4, "type": 0, "successors": [], "predecessors": []}])
            self.assertEqual(succ_calls, 1)

            # export_funcs skips get_all_comments in c_header and prototypes modes
            cmt_calls = 0
            api_analysis.get_prototype = lambda _fn: "void foo(void)"

            def fail_if_called(_ea):
                nonlocal cmt_calls
                cmt_calls += 1
                return {}

            api_analysis.get_all_comments = fail_if_called
            hdr = api_analysis.export_funcs.__wrapped__("0x1000", format="c_header")
            self.assertIn("void foo(void);", hdr["content"])
            proto = api_analysis.export_funcs.__wrapped__("0x1000", format="prototypes")
            self.assertEqual(len(proto["functions"]), 1)
            self.assertEqual(cmt_calls, 0)

            # api_composite: _filter_constants + analyze_component single-pass scan_function_body
            api_comp = importlib.import_module("ida_pro_mcp.ida_mcp.api_composite")
            filtered = api_comp._filter_constants(
                [
                    {"addr": "0x100", "value": "0x4", "decimal": 4},
                    {"addr": "0x104", "value": "0xdeadbeef", "decimal": 0xDEADBEEF},
                    {"addr": "0x108", "value": "0xffffffff", "decimal": 0xFFFFFFFF},
                ]
            )
            self.assertEqual([c["value"] for c in filtered], ["0xdeadbeef"])

            scan_calls = 0
            api_comp._resolve_addr = lambda s: int(s, 0)
            api_comp.get_prototype = lambda _f: "void fn()"
            api_comp._basic_block_info = lambda _ea: {"count": 1, "cyclomatic_complexity": 1}
            api_comp.get_callers = lambda _s: []

            def count_scan(ea, **kwargs):
                nonlocal scan_calls
                scan_calls += 1
                self.assertTrue(kwargs.get("include_strings"))
                self.assertTrue(kwargs.get("include_callees"))
                self.assertTrue(kwargs.get("include_globals"))
                return {
                    "strings": [{"addr": "0x5000", "length": 3, "string": "abc"}],
                    "constants": [],
                    "callees": [{"addr": "0x1000", "name": "fn_1000", "type": "internal"}],
                    "comments": {},
                    "assembly": None,
                    "globals": set(),
                }

            api_comp.scan_function_body = count_scan
            comp = api_comp.analyze_component.__wrapped__(["0x1000", "0x2000"])
            self.assertEqual(scan_calls, 2)
            self.assertEqual(comp["string_usage"], {"abc": ["fn_1000", "fn_2000"]})


class RedundantPassAndPaginationTests(unittest.TestCase):
    def test_decompile_single_hexrays_call_attaches_refs_and_handles_errors(self):
        with _mocked_ida_env() as stubs:
            stubs["ida_hexrays"].MERR_LICENSE = -1
            stubs["ida_hexrays"].hexrays_failure_t = lambda: types.SimpleNamespace(
                code=0, str="", errea=stubs["idaapi"].BADADDR
            )
            stubs["ida_hexrays"].ctree_item_t = type(
                "ctree_item_t", (), {"dstr": lambda self: "0x401000: return 1;"}
            )
            stubs["ida_hexrays"].init_hexrays_plugin = lambda: True

            decompile_calls = 0
            hexrays_direct_calls = 0

            fake_cfunc = types.SimpleNamespace(
                body="fake_body",
                get_pseudocode=lambda: [
                    types.SimpleNamespace(line="int main() {"),
                    types.SimpleNamespace(line="  return 1;"),
                    types.SimpleNamespace(line="}"),
                ],
                get_line_item=lambda *_args: True,
            )

            def fail_if_direct_decompile(*_args, **_kwargs):
                nonlocal hexrays_direct_calls
                hexrays_direct_calls += 1
                return fake_cfunc

            stubs["ida_hexrays"].decompile = fail_if_direct_decompile

            utils = importlib.import_module("ida_pro_mcp.ida_mcp.utils")
            api_analysis = importlib.import_module("ida_pro_mcp.ida_mcp.api_analysis")

            def fake_decompile_checked(ea):
                nonlocal decompile_calls
                decompile_calls += 1
                if ea == 0xDEAD:
                    raise utils.IDAError("Decompilation failed at 0xdead")
                return fake_cfunc

            utils.decompile_checked = fake_decompile_checked
            api_analysis.parse_address = lambda s: int(s, 0)

            collected_cfuncs: list[object] = []

            def fake_collect_refs(cfunc):
                collected_cfuncs.append(cfunc)
                return [{"addr": "0x5000", "name": "g_flag", "type": "data"}]

            api_analysis._collect_decompile_refs = fake_collect_refs

            # First page: single decompile_checked call, refs attached using same cfunc.
            res = api_analysis.decompile.__wrapped__("0x401000", offset=0)
            self.assertEqual(decompile_calls, 1)
            self.assertEqual(hexrays_direct_calls, 0)
            self.assertEqual(collected_cfuncs, [fake_cfunc])
            self.assertEqual(res["addr"], "0x401000")
            self.assertEqual(res["line_count"], 3)
            self.assertEqual(res["total_lines"], 3)
            self.assertFalse(res["truncated"])
            self.assertEqual(res["cursor"], {"done": True})
            self.assertEqual(res["refs"], [{"addr": "0x5000", "name": "g_flag", "type": "data"}])
            self.assertIn("int main() { /*0x401000*/", res["code"])

            # Subsequent page (offset > 0): single decompile_checked call, no refs collected.
            res_p2 = api_analysis.decompile.__wrapped__("0x401000", offset=1, max_lines=2)
            self.assertEqual(decompile_calls, 2)
            self.assertEqual(len(collected_cfuncs), 1)
            self.assertNotIn("refs", res_p2)
            self.assertTrue(res_p2["truncated"])
            self.assertEqual(res_p2["line_count"], 2)

            # Failure path: single decompile_checked call, identical error envelope.
            err_res = api_analysis.decompile.__wrapped__("0xdead", offset=0)
            self.assertEqual(decompile_calls, 3)
            self.assertIsNone(err_res["code"])
            self.assertEqual(err_res["error"], "Decompilation failed at 0xdead")
            self.assertEqual(err_res["cursor"], {"done": True})

            # decompile_function_safe preserves 2-tuple contract on success and failure.
            code, err = utils.decompile_function_safe(0x401000, include_addresses=False)
            self.assertIsNone(err)
            self.assertEqual(code, "int main() {\n  return 1;\n}")
            bad_code, bad_err = utils.decompile_function_safe(0xDEAD)
            self.assertIsNone(bad_code)
            self.assertEqual(bad_err, "Decompilation failed at 0xdead")

    def test_search_structs_single_udt_details_call(self):
        with _mocked_ida_env() as stubs:
            udt_details_calls: dict[int, int] = {}

            catalog_data = {
                1: ("MyStruct", 16, True, True, 3, False),
                2: ("MyUnion", 8, True, True, 2, True),
                3: ("MyBrokenUdt", 4, True, False, 0, False),
                4: ("OtherType", 4, False, False, 0, False),
                5: ("UnrelatedStruct", 12, True, True, 1, False),
            }

            class FakeUdtData:
                def __init__(self):
                    self._count = 0
                    self.is_union = False

                def size(self):
                    return self._count

            class FakeTinfo:
                def __init__(self):
                    self._ord = 0

                def get_numbered_type(self, _til, ordinal):
                    if ordinal in catalog_data:
                        self._ord = ordinal
                        return True
                    return False

                def get_type_name(self):
                    return catalog_data[self._ord][0]

                def get_size(self):
                    return catalog_data[self._ord][1]

                def is_udt(self):
                    return catalog_data[self._ord][2]

                def get_udt_details(self, udt_data):
                    udt_details_calls[self._ord] = udt_details_calls.get(self._ord, 0) + 1
                    _, _, _, ok, card, is_u = catalog_data[self._ord]
                    if ok:
                        udt_data._count = card
                        udt_data.is_union = is_u
                    return ok

            stubs["ida_typeinf"].tinfo_t = FakeTinfo
            stubs["ida_typeinf"].udt_type_data_t = FakeUdtData
            stubs["ida_typeinf"].get_ordinal_limit = lambda: 6

            api_types = importlib.import_module("ida_pro_mcp.ida_mcp.api_types")
            found = api_types.search_structs.__wrapped__("MY")
            self.assertEqual(
                found,
                [
                    {"name": "MyStruct", "size": 16, "cardinality": 3, "is_union": False, "ordinal": 1},
                    {"name": "MyUnion", "size": 8, "cardinality": 2, "is_union": True, "ordinal": 2},
                    {"name": "MyBrokenUdt", "size": 4, "cardinality": 0, "is_union": False, "ordinal": 3},
                ],
            )
            self.assertEqual(udt_details_calls, {1: 1, 2: 1, 3: 1})

    def test_type_query_paginates_before_materializing_and_preserves_typedef_udt(self):
        with _mocked_ida_env() as stubs:
            str_calls: list[str] = []
            udt_details_calls: dict[str, int] = {}

            class FakeMemberType:
                def __init__(self, name: str, size: int):
                    self._name = name
                    self._size = size

                def get_size(self):
                    return self._size

                def _print(self):
                    return self._name

                def get_type_name(self):
                    return self._name

                def __str__(self):
                    return self._name

            class FakeMember:
                def __init__(self, name: str, byte_off: int, type_name: str, size: int):
                    self.name = name
                    self._byte_off = byte_off
                    self.type = FakeMemberType(type_name, size)

                def begin(self):
                    return self._byte_off * 8

            class FakeUdtData(list):
                def __init__(self):
                    super().__init__()
                    self.is_union = False

            # Build 20 types including structs, unions, typedef-to-UDT, and pointers.
            type_specs: dict[int, dict] = {}
            for i in range(1, 21):
                if i == 5:
                    # Typedef aliasing a UDT: is_typedef() AND is_udt() are both True.
                    type_specs[i] = {
                        "name": f"Type_{i:02d}_TypedefUdt",
                        "size": 16,
                        "is_enum": False,
                        "is_typedef": True,
                        "is_func": False,
                        "is_ptr": False,
                        "is_udt": True,
                        "is_union": False,
                        "members": [FakeMember("f0", 0, "int", 4)],
                    }
                elif i % 4 == 0:
                    type_specs[i] = {
                        "name": f"Type_{i:02d}_Ptr",
                        "size": 8,
                        "is_enum": False,
                        "is_typedef": False,
                        "is_func": False,
                        "is_ptr": True,
                        "is_udt": False,
                        "is_union": False,
                        "pointed": "TargetType",
                    }
                else:
                    type_specs[i] = {
                        "name": f"Type_{i:02d}_Struct",
                        "size": i * 4,
                        "is_enum": False,
                        "is_typedef": False,
                        "is_func": False,
                        "is_ptr": False,
                        "is_udt": True,
                        "is_union": (i == 2),
                        "members": [
                            FakeMember("a", 0, "uint32_t", 4),
                            FakeMember("b", 4, "SubStruct", 8),
                        ],
                    }

            class FakeTinfo:
                def __init__(self):
                    self._spec: dict | None = None

                def get_numbered_type(self, _til, ordinal):
                    spec = type_specs.get(ordinal)
                    if spec is None:
                        return False
                    self._spec = spec
                    return True

                def get_type_name(self):
                    return self._spec["name"] if self._spec else ""

                def get_size(self):
                    return self._spec["size"] if self._spec else 0

                def is_enum(self):
                    return self._spec["is_enum"]

                def is_typedef(self):
                    return self._spec["is_typedef"]

                def is_func(self):
                    return self._spec["is_func"]

                def is_ptr(self):
                    return self._spec["is_ptr"]

                def is_udt(self):
                    return self._spec["is_udt"]

                def get_udt_details(self, udt_data):
                    name = self._spec["name"]
                    udt_details_calls[name] = udt_details_calls.get(name, 0) + 1
                    udt_data.is_union = self._spec["is_union"]
                    udt_data.extend(self._spec.get("members", []))
                    return True

                def get_pointed_object(self, out_tif):
                    if self._spec and self._spec.get("pointed"):
                        out_tif._spec = {"name": self._spec["pointed"]}
                        return True
                    return False

                def __str__(self):
                    name = self._spec["name"]
                    str_calls.append(name)
                    return f"decl {name}"

            stubs["ida_typeinf"].tinfo_t = FakeTinfo
            stubs["ida_typeinf"].udt_type_data_t = FakeUdtData
            stubs["ida_typeinf"].get_ordinal_limit = lambda: 21

            api_types = importlib.import_module("ida_pro_mcp.ida_mcp.api_types")

            orig_type_kind = api_types._type_kind
            type_kind_calls = 0

            def counting_type_kind(tif):
                nonlocal type_kind_calls
                type_kind_calls += 1
                return orig_type_kind(tif)

            api_types._type_kind = counting_type_kind

            # Clear UDT detail counts from catalog build (_type_kind calls get_udt_details for non-typedef UDTs)
            # and verify query-time calls separately.
            res_list = api_types.type_query.__wrapped__(
                [
                    {
                        "kind": "udt",
                        "offset": 2,
                        "count": 3,
                        "sort_by": "ordinal",
                        "include_decl": True,
                        "include_members": True,
                        "include_relationships": True,
                    },
                    {
                        "kind": "typedef",
                        "offset": 0,
                        "count": 10,
                        "include_decl": False,
                    },
                ]
            )

            # _type_kind computed exactly once per ordinal across both queries.
            self.assertEqual(type_kind_calls, 20)

            udt_res, typedef_res = res_list
            # 15 UDTs total (20 - 5 pointers; ordinal 5 typedef-to-UDT MUST be included!).
            self.assertEqual(udt_res["total"], 15)
            self.assertEqual(udt_res["next_offset"], 5)
            # Ordinals of UDTs: 1, 2, 3, 5, 6, ... -> slice [2:5] is ordinals 3, 5, 6.
            self.assertEqual([r["ordinal"] for r in udt_res["data"]], [3, 5, 6])
            # Ordinal 5 keeps kind="typedef" while matching kind="udt".
            self.assertEqual(udt_res["data"][1]["kind"], "typedef")
            # str(tif) was called ONLY for the 3 paged rows (second query had include_decl=False).
            self.assertEqual(
                str_calls,
                ["Type_03_Struct", "Type_05_TypedefUdt", "Type_06_Struct"],
            )
            # Check members + relationships were both populated from a single get_udt_details call per paged row.
            self.assertEqual(udt_res["data"][0]["member_count"], 2)
            self.assertEqual(udt_res["data"][0]["related_types"], ["SubStruct", "uint32_t"])
            # Ordinal 5 (typedef-to-UDT): _type_kind returned early on is_typedef(), so only 1 call total during materialization!
            self.assertEqual(udt_details_calls["Type_05_TypedefUdt"], 1)
            # Ordinals 3 & 6: 1 call in _type_kind + 1 shared call for members & relationships = 2 total (not 3).
            self.assertEqual(udt_details_calls["Type_03_Struct"], 2)
            self.assertEqual(udt_details_calls["Type_06_Struct"], 2)
            # Non-paged UDTs (e.g. ordinal 7): only 1 call from _type_kind, 0 during materialization.
            self.assertEqual(udt_details_calls["Type_07_Struct"], 1)

            # Typedef query matches ordinal 5 only.
            self.assertEqual(typedef_res["total"], 1)
            self.assertEqual([r["ordinal"] for r in typedef_res["data"]], [5])

    def test_func_profile_early_stop_and_single_func_items_pass(self):
        with _mocked_ida_env() as stubs:
            func_eas = [0x1000 + i * 0x100 for i in range(50)]
            func_sizes = {ea: 0x20 + ((idx % 5) * 0x10) for idx, ea in enumerate(func_eas)}
            func_names = {
                ea: f"alpha_{idx:02d}" if idx % 2 == 0 else f"beta_{idx:02d}"
                for idx, ea in enumerate(func_eas)
            }
            yielded_functions = 0
            func_items_calls: dict[int, int] = {}

            def fake_functions():
                nonlocal yielded_functions
                for ea in func_eas:
                    yielded_functions += 1
                    yield ea

            def fake_get_func(ea):
                for start in func_eas:
                    if start <= ea < start + func_sizes[start]:
                        return types.SimpleNamespace(
                            start_ea=start, end_ea=start + func_sizes[start]
                        )
                return None

            def fake_func_items(start_ea):
                func_items_calls[start_ea] = func_items_calls.get(start_ea, 0) + 1
                return [start_ea, start_ea + 4, start_ea + 8]

            def fake_decode(insn, ea):
                if ea % 0x100 == 0:
                    insn.itype = stubs["idaapi"].NN_call
                    insn.ops = [types.SimpleNamespace(type=stubs["idaapi"].o_imm, value=0x42)]
                    return 4
                insn.itype = 0
                insn.ops = []
                return 4

            stubs["idautils"].Functions = fake_functions
            stubs["idautils"].FuncItems = fake_func_items
            stubs["idautils"].CodeRefsFrom = lambda ea, _f=0: [0x1100] if ea % 0x100 == 4 else []
            stubs["idautils"].CodeRefsTo = lambda _ea, _f=0: []
            stubs["idautils"].DataRefsFrom = lambda ea: [0x9000] if ea % 0x100 == 8 else []
            stubs["idautils"].XrefsFrom = lambda *_args, **_kwargs: (_ for _ in ()).throw(
                AssertionError("_scan_function_items should use DataRefsFrom, not XrefsFrom")
            )
            stubs["idaapi"].get_func = fake_get_func
            stubs["idaapi"].FlowChart = lambda _fn: [object(), object()]
            stubs["idaapi"].decode_insn = fake_decode
            stubs["ida_funcs"].get_func_name = lambda ea: func_names.get(ea, "")
            stubs["ida_nalt"].get_tinfo = lambda _tif, _ea: True
            stubs["ida_nalt"].get_str_type = lambda ea: stubs["ida_nalt"].STRTYPE_C if ea == 0x9000 else -1
            stubs["idc"].get_strlit_contents = lambda ea: b"hello" if ea == 0x9000 else None

            api_analysis = importlib.import_module("ida_pro_mcp.ida_mcp.api_analysis")

            # 1) Default ascending addr order stops after offset + count + 1 = 2 + 3 + 1 = 6 functions.
            res = api_analysis.func_profile.__wrapped__(
                {"offset": 2, "count": 3, "include_lists": True}
            )
            self.assertEqual(yielded_functions, 6)
            self.assertEqual(res[0]["next_offset"], 5)
            self.assertEqual([item["addr"] for item in res[0]["data"]], ["0x1200", "0x1300", "0x1400"])
            # Each profiled function walked FuncItems exactly ONCE (not 4 times).
            self.assertEqual(func_items_calls, {0x1200: 1, 0x1300: 1, 0x1400: 1})
            first = res[0]["data"][0]
            self.assertEqual(first["instruction_count"], 3)
            self.assertEqual(first["basic_block_count"], 2)
            self.assertEqual(first["callee_count"], 1)
            self.assertEqual(first["callees"], [{"addr": "0x1100", "name": "beta_01"}])
            self.assertEqual(first["string_ref_count"], 1)
            self.assertEqual(first["strings"], [{"addr": "0x9000", "length": 5, "string": "hello"}])
            self.assertEqual(first["constant_count"], 1)
            self.assertEqual(first["constants"], [{"addr": "0x1200", "value": "0x42", "decimal": 66}])

            # 2) Filtered streaming stops as soon as offset + count + 1 matching functions are found.
            yielded_functions = 0
            res_filt = api_analysis.func_profile.__wrapped__(
                {"filter": "beta_*", "offset": 1, "count": 2}
            )
            # beta_ functions are odd indices: 1, 3, 5, 7 -> 4th match is index 7 (8th yielded function).
            self.assertEqual(yielded_functions, 8)
            self.assertEqual(res_filt[0]["next_offset"], 3)
            self.assertEqual([item["name"] for item in res_filt[0]["data"]], ["beta_03", "beta_05"])

            # 3) Size descending preserves stable tie-breaking (ascending start_ea for equal sizes).
            res_size = api_analysis.func_profile.__wrapped__(
                {"sort_by": "size", "descending": True, "offset": 0, "count": 3}
            )
            # Largest size is 0x60 at indices 4, 9, 14, ... -> stable sort keeps 0x1400, 0x1900, 0x1e00.
            self.assertEqual([item["addr"] for item in res_size[0]["data"]], ["0x1400", "0x1900", "0x1e00"])

    def test_survey_binary_single_pass_matches_three_pass_helpers(self):
        with _mocked_ida_env() as stubs:
            stubs["idaapi"].FUNC_LIB = 1
            stubs["idaapi"].FUNC_THUNK = 2
            stubs["idaapi"].fl_CF = 17
            stubs["idaapi"].fl_CN = 19
            stubs["idaapi"].get_imagebase = lambda: 0x400000
            stubs["ida_ida"].inf_get_procname = lambda: "metapc"
            stubs["ida_ida"].inf_is_64bit = lambda: True
            stubs["ida_ida"].inf_is_32bit_exactly = lambda: False
            stubs["ida_ida"].inf_get_min_ea = lambda: 0x400000
            stubs["ida_ida"].inf_get_max_ea = lambda: 0x410000
            stubs["ida_ida"].inf_get_omin_ea = lambda: 0x400000
            stubs["ida_ida"].inf_get_omax_ea = lambda: 0x410000
            stubs["ida_ida"].inf_is_be = lambda: False
            stubs["ida_nalt"].get_root_filename = lambda: "sample.bin"
            stubs["ida_nalt"].get_import_module_qty = lambda: 0
            stubs["ida_segment"].get_segm_qty = lambda: 0
            stubs["idautils"].Segments = list
            stubs["idautils"].peutils_t = lambda: types.SimpleNamespace(header=lambda: b"")

            stubs["idaapi"].XREF_FAR = 2
            # Consistent bidirectional call graph with 8 functions (first 6 analyzed under _MAX_FUNC_ITER=6):
            # - 0x1000 (main) calls 0x1100, 0x1200, 0x1400
            # - 0x1100 (sub_1100) calls 0x1300 (FUNC_LIB) and 0x1400
            # - 0x1200 (helper) calls 0x1100 and 0x1400
            # - 0x1300 (lib_printf, FUNC_LIB) has incoming call from 0x1100 and from outside-cap 0x1600 + non-func 0x9999
            # - 0x1400 (thunk_fn) has incoming calls from 0x1000, 0x1100, 0x1200
            # - 0x1500 (sub_1500) is an isolated root+leaf
            # - 0x1600, 0x1700 are outside _MAX_FUNC_ITER=6
            specs = {
                0x1000: ("main", 0x80, 0, [], [0x1100, 0x1200, 0x1400]),
                0x1100: ("sub_1100", 0x40, 0, [(0x1000, 17), (0x1200, 19)], [0x1300, 0x1400]),
                0x1200: ("helper", 0x120, 0, [(0x1000, 17)], [0x1100, 0x1400]),
                0x1300: ("lib_printf", 0x30, 1, [(0x1100, 17), (0x1600, 17), (0x9999, 17)], []),
                0x1400: ("thunk_fn", 0x8, 2, [(0x1000, 17), (0x1100, 17), (0x1200, 17)], []),
                0x1500: ("sub_1500", 0x50, 0, [], []),
                0x1600: ("extra_named", 0x40, 0, [(0x1000, 17)], [0x1300]),
                0x1700: ("sub_1700", 0x40, 0, [], []),
            }
            all_eas = list(specs.keys())

            counts = {"get_func": 0, "XrefsTo": 0, "FuncItems": 0}
            xrefs_from_flags: list[int] = []

            def fake_get_func(ea):
                counts["get_func"] += 1
                if ea not in specs:
                    return None
                _name, size, flags, _in, _out = specs[ea]
                return types.SimpleNamespace(
                    start_ea=ea, end_ea=ea + size, flags=flags, size=lambda s=size: s
                )

            def fake_xrefs_to(ea, _flags=0):
                counts["XrefsTo"] += 1
                for frm, xtype in specs[ea][3]:
                    yield types.SimpleNamespace(frm=frm, type=xtype)

            def fake_func_items(ea):
                counts["FuncItems"] += 1
                return [ea]

            def fake_xrefs_from(item_ea, flags=0):
                xrefs_from_flags.append(flags)
                for target in specs[item_ea][4]:
                    yield types.SimpleNamespace(to=target, type=17)

            stubs["idaapi"].get_func = fake_get_func
            stubs["idaapi"].get_name = lambda ea: specs[ea][0]
            stubs["idc"].get_idb_path = lambda: "/tmp/sample.idb"
            stubs["idc"].get_name = lambda ea, _flags=0: specs[ea][0]
            stubs["idautils"].Functions = lambda: all_eas
            stubs["idautils"].XrefsTo = fake_xrefs_to
            stubs["idautils"].FuncItems = fake_func_items
            stubs["idautils"].XrefsFrom = fake_xrefs_from

            api_survey = importlib.import_module("ida_pro_mcp.ida_mcp.api_survey")
            api_survey._get_strings_cache = lambda: []
            api_survey._MAX_FUNC_ITER = 6  # exercise truncation on 8 functions

            # Standard mode: XrefsTo runs on capped 6, FuncItems runs only on top non-lib interesting funcs (5 <= 15) with XREF_FAR.
            std_res = api_survey.survey_binary.__wrapped__(detail_level="standard")
            self.assertEqual(counts["XrefsTo"], 6)
            self.assertEqual(counts["FuncItems"], 5)
            self.assertTrue(xrefs_from_flags)
            self.assertTrue(all(f == 2 for f in xrefs_from_flags))
            self.assertIn("_note", std_res)
            # Call edges within analyzed[:6]: 0x1000->(1100,1200,1400) [3], 0x1100->(1300,1400) [2], 0x1200->(1100,1400) [2] = 7.
            # Outside caller 0x1600 and non-func 0x9999 are excluded; 0x1300, 0x1400, 0x1500 are leaves (3 leaves).
            self.assertEqual(std_res["call_graph_summary"]["total_edges"], 7)
            self.assertEqual(std_res["call_graph_summary"]["leaf_functions_count"], 3)

            # Verify exact output parity with the helper functions.
            expected_stats = api_survey._build_statistics(all_eas, 0, 0)
            expected_interesting = api_survey._build_interesting_functions(all_eas[:6], True)
            expected_cg = api_survey._build_call_graph_summary(all_eas[:6])
            self.assertEqual(std_res["statistics"], expected_stats)
            self.assertEqual(std_res["interesting_functions"], expected_interesting)
            self.assertEqual(std_res["call_graph_summary"], expected_cg)

            # Minimal mode: zero XrefsTo/FuncItems calls, identical statistics.
            counts["get_func"] = counts["XrefsTo"] = counts["FuncItems"] = 0
            min_res = api_survey.survey_binary.__wrapped__(detail_level="minimal")
            self.assertEqual(counts["get_func"], 8)
            self.assertEqual(counts["XrefsTo"], 0)
            self.assertEqual(counts["FuncItems"], 0)
            self.assertEqual(min_res["statistics"], expected_stats)
            self.assertNotIn("interesting_functions", min_res)
            self.assertNotIn("call_graph_summary", min_res)

            # >15 functions regression: FuncItems runs at most 15 times even when 25 functions are analyzed.
            big_eas = [0x2000 + i * 0x20 for i in range(25)]
            big_specs = {
                ea: (
                    f"fn_{i}",
                    0x20,
                    0,
                    [(big_eas[0], 17)] if i > 0 else [],
                    big_eas[1:] if i == 0 else [],
                )
                for i, ea in enumerate(big_eas)
            }
            specs.clear()
            specs.update(big_specs)
            all_eas[:] = big_eas
            api_survey._MAX_FUNC_ITER = 100
            counts["FuncItems"] = 0
            xrefs_from_flags.clear()
            big_res = api_survey.survey_binary.__wrapped__(detail_level="standard")
            self.assertEqual(len(big_res["interesting_functions"]), 15)
            self.assertEqual(counts["FuncItems"], 15)
            self.assertTrue(all(f == 2 for f in xrefs_from_flags))
            self.assertEqual(big_res["call_graph_summary"]["total_edges"], 24)
            self.assertEqual(big_res["call_graph_summary"]["leaf_functions_count"], 24)


class SerializationAndCachingPerfTests(unittest.TestCase):
    def test_jsonrpc_dispatch_skips_debug_json_dumps_at_info_level(self):
        import logging
        from unittest import mock

        with _mocked_ida_env():
            jsonrpc = importlib.import_module("ida_pro_mcp.ida_mcp.zeromcp.jsonrpc")
            reg = jsonrpc.JsonRpcRegistry()
            reg.method(lambda x: {"echo": x}, name="echo_method")

            orig_level = jsonrpc.logger.level
            try:
                jsonrpc.logger.setLevel(logging.INFO)
                with mock.patch.object(jsonrpc.json, "dumps", wraps=jsonrpc.json.dumps) as spy:
                    resp = reg.dispatch({
                        "jsonrpc": "2.0",
                        "method": "echo_method",
                        "params": {"x": "a" * 300},
                        "id": 1,
                    })
                self.assertEqual(resp["result"], {"echo": "a" * 300})
                self.assertEqual(spy.call_count, 0)

                # At DEBUG level, identical truncated [MCP] >> and [MCP] << log lines are emitted
                jsonrpc.logger.setLevel(logging.DEBUG)
                with self.assertLogs(jsonrpc.logger, level="DEBUG") as cm:
                    resp_dbg = reg.dispatch({
                        "jsonrpc": "2.0",
                        "method": "echo_method",
                        "params": {"x": "b" * 300},
                        "id": 2,
                    })
                self.assertEqual(resp_dbg["result"], {"echo": "b" * 300})
                logged_request = jsonrpc.json.dumps({"x": "b" * 300}, default=str)[:200] + "..."
                logged_result = jsonrpc.json.dumps({"echo": "b" * 300}, default=str)[:200] + "..."
                self.assertEqual(len(cm.records), 2)
                self.assertEqual(cm.records[0].getMessage(), f"[MCP] >> echo_method({logged_request})")
                self.assertRegex(
                    cm.records[1].getMessage(),
                    rf"^\[MCP\] << echo_method \(\d+\.\dms\) {re.escape(logged_result)}$",
                )
            finally:
                jsonrpc.logger.setLevel(orig_level)

    def test_limit_output_response_reuses_serialized_text_and_preview(self):
        import json
        from unittest import mock

        with _mocked_ida_env():
            rpc = importlib.import_module("ida_pro_mcp.ida_mcp.rpc")

            # Legacy dual-payload mode: under-limit response reuses content[0]["text"] (0 json.dumps)
            small_data = {"items": [1, 2, 3]}
            mcp = importlib.import_module("ida_pro_mcp.ida_mcp.zeromcp.mcp")
            with mock.patch.dict(os.environ, {"IDA_MCP_LEGACY_DUAL_PAYLOAD": "1"}):
                under_limit_resp = mcp.build_tool_call_envelope(small_data)
                with mock.patch.object(rpc.json, "dumps", wraps=rpc.json.dumps) as spy:
                    out = rpc._limit_output_response(under_limit_resp)
                self.assertIs(out, under_limit_resp)
                self.assertEqual(spy.call_count, 0)

                # Fallback cleanly when content is missing
                no_content_resp = {"structuredContent": small_data, "isError": False}
                with mock.patch.object(rpc.json, "dumps", wraps=rpc.json.dumps) as spy:
                    out_no_content = rpc._limit_output_response(no_content_resp)
                self.assertIs(out_no_content, no_content_resp)
                self.assertEqual(spy.call_count, 1)

                # Over-limit response reuses serialized preview string instead of re-dumping preview
                big_data = {"items": [{"k": "x" * 200} for _ in range(400)]}
                over_limit_resp = mcp.build_tool_call_envelope(big_data)
                with mock.patch.object(rpc.json, "dumps", wraps=rpc.json.dumps) as spy:
                    limited = rpc._limit_output_response(over_limit_resp)
                self.assertIn("_meta", limited)
                self.assertTrue(limited["_meta"]["ida_mcp"]["output_truncated"])
                self.assertLessEqual(
                    len(json.dumps(limited["structuredContent"])),
                    rpc.OUTPUT_LIMIT_PREVIEW_MAX_CHARS,
                )
                # Only 1 json.dumps call (inside _truncate_value_with_serialized fast-path),
                # zero extra dumps for measuring big_data or re-serializing preview.
                self.assertEqual(spy.call_count, 1)
                self.assertEqual(
                    json.loads(limited["content"][0]["text"]),
                    limited["structuredContent"],
                )

    def test_legacy_limit_sizes_structured_result_not_an_unrelated_text_block(self):
        import json
        from unittest import mock

        with _mocked_ida_env(), mock.patch.dict(os.environ, {"IDA_MCP_LEGACY_DUAL_PAYLOAD": "1"}):
            rpc = importlib.import_module("ida_pro_mcp.ida_mcp.rpc")
            mcp = importlib.import_module("ida_pro_mcp.ida_mcp.zeromcp.mcp")
            with mock.patch.object(rpc, "OUTPUT_LIMIT_MAX_CHARS", 24):
                # Lists use a result wrapper in structuredContent. Its bytes count toward the bound.
                envelope = mcp.build_tool_call_envelope(["a" * 16])
                plain_wire = json.loads(json.dumps(envelope))
                self.assertEqual(set(plain_wire), {"content", "structuredContent", "isError"})
                limited = rpc._limit_output_response(envelope)
                self.assertTrue(limited["_meta"]["ida_mcp"]["output_truncated"])
                self.assertEqual(
                    limited["_meta"]["ida_mcp"]["total_chars"],
                    len(json.dumps(envelope["structuredContent"], separators=(",", ":"))),
                )

                # An external envelope can carry a text summary unrelated to the structured value.
                summarized = dict(envelope, content=[{"type": "text", "text": "short summary"}])
                limited = rpc._limit_output_response(summarized)
                self.assertTrue(limited["_meta"]["ida_mcp"]["output_truncated"])

    def test_mcp_resource_regex_cache_and_invalidation(self):
        import json
        import re
        from unittest import mock

        with _mocked_ida_env():
            mcp_mod = importlib.import_module("ida_pro_mcp.ida_mcp.zeromcp.mcp")
            srv = mcp_mod.McpServer("regex-cache-test")

            @srv.resource("ida://funcs/{addr}/xref/{kind}")
            def read_func(addr: str, kind: str) -> dict:
                return {"addr": addr, "kind": kind}

            with mock.patch.object(mcp_mod.re, "compile", wraps=re.compile) as spy:
                res1 = srv._mcp_resources_read("ida://funcs/0x401000/xref/code")
                res2 = srv._mcp_resources_read("ida://funcs/0x402000/xref/data")
            self.assertEqual(spy.call_count, 1)
            self.assertEqual(json.loads(res1["contents"][0]["text"]), {"addr": "0x401000", "kind": "code"})
            self.assertEqual(json.loads(res2["contents"][0]["text"]), {"addr": "0x402000", "kind": "data"})

            # Re-registering the URI invalidates the cached compiled regex
            @srv.resource("ida://funcs/{addr}/xref/{kind}")
            def read_func(addr: str, kind: str) -> dict:  # noqa: F811
                return {"addr_v2": addr, "kind": kind}

            self.assertNotIn("ida://funcs/{addr}/xref/{kind}", srv._resource_regex_cache)
            res3 = srv._mcp_resources_read("ida://funcs/0x403000/xref/data")
            self.assertEqual(json.loads(res3["contents"][0]["text"]), {"addr_v2": "0x403000", "kind": "data"})
            self.assertIn("ida://funcs/{addr}/xref/{kind}", srv._resource_regex_cache)

    def test_mcp_tool_schema_cache_and_dynamic_mutations(self):
        from unittest import mock

        with _mocked_ida_env():
            mcp_mod = importlib.import_module("ida_pro_mcp.ida_mcp.zeromcp.mcp")
            extensions = {"dbg": {"dbg_step"}}
            srv = mcp_mod.McpServer("schema-cache-test", extensions=extensions)

            @srv.tool
            def alpha(x: int) -> dict:
                """Alpha tool."""
                return {"x": x}

            @srv.tool
            def dbg_step() -> dict:
                """Step debugger."""
                return {"ok": True}

            with mock.patch.object(
                srv, "_generate_tool_schema", wraps=srv._generate_tool_schema
            ) as spy:
                first = srv._mcp_tools_list()
                second = srv._mcp_tools_list()
            self.assertEqual([t["name"] for t in first["tools"]], ["alpha"])
            self.assertEqual([t["name"] for t in second["tools"]], ["alpha"])
            self.assertEqual(spy.call_count, 1)

            # Enabling ?ext=dbg immediately exposes dbg_step
            srv._enabled_extensions.data = {"dbg"}
            try:
                with_ext = srv._mcp_tools_list()
                self.assertEqual([t["name"] for t in with_ext["tools"]], ["alpha", "dbg_step"])
            finally:
                srv._enabled_extensions.data = set()

            def alpha_v2(x: str) -> dict:
                """Replacement tool with a different parameter type."""
                return {"x": x}

            srv.tools.methods["alpha"] = alpha_v2
            schema = srv._mcp_tools_list()["tools"][0]["inputSchema"]
            self.assertEqual(schema["properties"]["x"]["type"], "string")

            # Direct dict mutation on tools.methods immediately reflects in tools/list
            srv.tools.methods.pop("alpha")
            after_remove = srv._mcp_tools_list()
            self.assertEqual(after_remove["tools"], [])


class StreamingPaginationAndFusedScanTests(unittest.TestCase):
    def test_streaming_list_funcs_globals_imports_and_sorted_func_query(self):
        with _mocked_ida_env() as stubs:
            func_eas = [0x1000 + i * 0x10 for i in range(20)]
            func_yielded = 0

            def gen_functions():
                nonlocal func_yielded
                for ea in func_eas:
                    func_yielded += 1
                    yield ea

            stubs["idautils"].Functions = gen_functions
            stubs["idaapi"].get_func = lambda ea: (
                types.SimpleNamespace(start_ea=ea, end_ea=ea + (0x20 if (ea // 0x10) % 2 == 0 else 0x8))
                if ea in func_eas
                else None
            )
            stubs["ida_funcs"].get_func_name = lambda ea: (
                f"match_fn_{ea:x}" if (ea // 0x10) % 2 == 0 else f"other_fn_{ea:x}"
            )
            stubs["ida_nalt"].get_tinfo = lambda _tif, ea: ((ea // 0x10) % 4 == 0)

            name_entries = [(0x3000 + i * 4, f"g_{i}") for i in range(20)]
            name_yielded = 0

            def gen_names():
                nonlocal name_yielded
                for pair in name_entries:
                    name_yielded += 1
                    yield pair

            stubs["idautils"].Names = gen_names

            # Imports: 3 modules, 10 imports each
            modules = [
                ("kernel32.dll", [(0x5000 + i, f"KFunc{i}", i) for i in range(10)]),
                ("user32.dll", [(0x6000 + i, f"UFunc{i}", i) for i in range(10)]),
                ("ntdll.dll", [(0x7000 + i, f"NtFunc{i}", i) for i in range(10)]),
            ]
            enum_modules_called: list[int] = []
            enum_items_visited = 0

            stubs["ida_nalt"].get_import_module_qty = lambda: len(modules)
            stubs["ida_nalt"].get_import_module_name = lambda idx: modules[idx][0]

            def fake_enum_imports(idx, cb):
                nonlocal enum_items_visited
                enum_modules_called.append(idx)
                for ea, name, ordinal in modules[idx][1]:
                    enum_items_visited += 1
                    if not cb(ea, name, ordinal):
                        break

            stubs["ida_nalt"].enum_import_names = fake_enum_imports

            api_core = importlib.import_module("ida_pro_mcp.ida_mcp.api_core")
            api_core.get_function = lambda ea, raise_error=True: {
                "addr": hex(ea),
                "name": stubs["ida_funcs"].get_func_name(ea),
                "size": "0x10",
            }

            # 1. list_funcs unfiltered streams and stops at offset + count + 1
            func_yielded = 0
            page = api_core.list_funcs.__wrapped__({"offset": 2, "count": 3})[0]
            self.assertEqual([f["addr"] for f in page["data"]], [hex(ea) for ea in func_eas[2:5]])
            self.assertEqual(page["next_offset"], 5)
            self.assertEqual(func_yielded, 6)

            # Negative offset clamps to 0; count <= 0 respects IDA_MCP_MAX_PAGE_SIZE
            old_max = os.environ.get("IDA_MCP_MAX_PAGE_SIZE")
            os.environ["IDA_MCP_MAX_PAGE_SIZE"] = "4"
            try:
                func_yielded = 0
                page_clamped = api_core.list_funcs.__wrapped__({"offset": -5, "count": 0})[0]
                self.assertEqual(len(page_clamped["data"]), 4)
                self.assertEqual(page_clamped["next_offset"], 4)
                self.assertEqual(func_yielded, 5)
            finally:
                if old_max is None:
                    os.environ.pop("IDA_MCP_MAX_PAGE_SIZE", None)
                else:
                    os.environ["IDA_MCP_MAX_PAGE_SIZE"] = old_max

            # list_funcs filtered stops early
            func_yielded = 0
            page_filt = api_core.list_funcs.__wrapped__({"filter": "match_*", "offset": 1, "count": 2})[0]
            self.assertEqual(len(page_filt["data"]), 2)
            self.assertEqual(page_filt["next_offset"], 3)
            self.assertLess(func_yielded, len(func_eas))

            # 2. list_globals streams and stops at offset + count + 1
            name_yielded = 0
            gpage = api_core.list_globals.__wrapped__({"offset": 1, "count": 3})[0]
            self.assertEqual([g["name"] for g in gpage["data"]], ["g_1", "g_2", "g_3"])
            self.assertEqual(gpage["next_offset"], 4)
            self.assertEqual(name_yielded, 5)

            # 3. imports stops enum_import_names via False return
            enum_modules_called.clear()
            enum_items_visited = 0
            ipage = api_core.imports.__wrapped__(offset=1, count=3)
            self.assertEqual([x["imported_name"] for x in ipage["data"]], ["KFunc1", "KFunc2", "KFunc3"])
            self.assertEqual(ipage["next_offset"], 4)
            self.assertEqual(enum_modules_called, [0])
            self.assertEqual(enum_items_visited, 5)

            # 4. single-query imports_query skips non-matching modules completely
            enum_modules_called.clear()
            enum_items_visited = 0
            iq = api_core.imports_query.__wrapped__({"module": "user32*", "offset": 0, "count": 2})[0]
            self.assertEqual([x["imported_name"] for x in iq["data"]], ["UFunc0", "UFunc1"])
            self.assertEqual(iq["next_offset"], 2)
            self.assertEqual(enum_modules_called, [1])
            self.assertEqual(enum_items_visited, 3)

            # A tail chunk can make IDA report an earlier function in a later segment.
            stubs["idautils"].Functions = lambda: iter([*reversed(func_eas), func_eas[0]])
            fq = api_core.func_query.__wrapped__(
                {"filter": "match_*", "min_size": 0x10, "offset": 1, "count": 2, "sort_by": "addr"}
            )[0]
            self.assertEqual([f["addr"] for f in fq["data"]], [hex(func_eas[0]), hex(func_eas[2])])
            self.assertEqual(fq["next_offset"], 3)

            fq_desc = api_core.func_query.__wrapped__(
                {"offset": 0, "count": 2, "sort_by": "addr", "descending": True}
            )[0]
            self.assertEqual([f["addr"] for f in fq_desc["data"]], [hex(func_eas[-1]), hex(func_eas[-2])])

    def test_entity_query_deferred_enrichment_and_projection(self):
        with _mocked_ida_env() as stubs:
            func_eas = [0x1000, 0x1100, 0x1200, 0x1300]
            all_names = [(0x1000, "fn_1000"), (0x3000, "g_0"), (0x3010, "g_1"), (0x3020, "g_2"), (0x5000, "imp_a")]

            seg_calls = 0
            size_calls = 0
            func_calls = 0
            import_calls = 0

            stubs["idautils"].Functions = lambda: list(func_eas)
            stubs["idautils"].Names = lambda: list(all_names)

            def fake_get_func(ea):
                nonlocal func_calls
                func_calls += 1
                if ea in func_eas:
                    return types.SimpleNamespace(start_ea=ea, end_ea=ea + 0x20)
                return None

            def fake_getseg(ea):
                nonlocal seg_calls
                seg_calls += 1
                return types.SimpleNamespace(name=".text" if ea < 0x2000 else ".data")

            def fake_get_item_size(ea):
                nonlocal size_calls
                size_calls += 1
                return (ea - 0x3000) + 4

            stubs["idaapi"].get_func = fake_get_func
            stubs["idaapi"].getseg = fake_getseg
            stubs["idaapi"].get_segm_name = lambda seg: seg.name
            stubs["ida_funcs"].get_func_name = lambda ea: f"fn_{ea:x}"
            stubs["ida_nalt"].get_tinfo = lambda _tif, _ea: False
            stubs["idc"].get_item_size = fake_get_item_size

            def fake_get_import_qty():
                nonlocal import_calls
                import_calls += 1
                return 1

            stubs["ida_nalt"].get_import_module_qty = fake_get_import_qty
            stubs["ida_nalt"].get_import_module_name = lambda _i: "kernel32.dll"
            stubs["ida_nalt"].enum_import_names = lambda _i, cb: cb(0x5000, "imp_a", 1)

            api_core = importlib.import_module("ida_pro_mcp.ida_mcp.api_core")
            api_core._strings_cache = [(0x4000, "s0"), (0x4010, "s1"), (0x4020, "s2")]

            # 1. globals: size & segment deferred to paginated slice only (1 item out of 4)
            seg_calls = size_calls = 0
            res_g = api_core.entity_query.__wrapped__({"kind": "globals", "offset": 1, "count": 1})[0]
            self.assertEqual(res_g["total"], 4)
            self.assertEqual(len(res_g["data"]), 1)
            self.assertEqual(res_g["data"][0]["addr"], "0x3010")
            self.assertEqual(seg_calls, 1)
            self.assertEqual(size_calls, 1)

            # globals with fields=["addr", "name"] skips size & segment completely
            seg_calls = size_calls = 0
            res_g_proj = api_core.entity_query.__wrapped__(
                {"kind": "globals", "offset": 0, "count": 2, "fields": ["addr", "name"]}
            )[0]
            self.assertEqual(res_g_proj["total"], 4)
            self.assertEqual(seg_calls, 0)
            self.assertEqual(size_calls, 0)

            # globals sorted by size enriches early and sorts accurately
            seg_calls = size_calls = 0
            res_g_sort = api_core.entity_query.__wrapped__(
                {"kind": "globals", "sort_by": "size", "descending": True, "count": 1}
            )[0]
            self.assertEqual(res_g_sort["data"][0]["addr"], "0x5000")
            self.assertEqual(size_calls, 4)
            self.assertEqual(seg_calls, 1)

            # 2. strings: segment deferred and skipped when projected out
            seg_calls = 0
            res_s_proj = api_core.entity_query.__wrapped__(
                {"kind": "strings", "offset": 0, "count": 1, "fields": ["addr", "text"]}
            )[0]
            self.assertEqual(res_s_proj["total"], 3)
            self.assertEqual(seg_calls, 0)

            # 3. names: get_func, segment, and _collect_imports all skipped when projected out
            seg_calls = func_calls = import_calls = 0
            res_n_proj = api_core.entity_query.__wrapped__(
                {"kind": "names", "offset": 0, "count": 2, "fields": ["addr", "name"]}
            )[0]
            self.assertEqual(res_n_proj["total"], 5)
            self.assertEqual(seg_calls, 0)
            self.assertEqual(func_calls, 0)
            self.assertEqual(import_calls, 0)

            # names full fields: enriches ONLY the 1 returned row
            seg_calls = func_calls = import_calls = 0
            res_n_page = api_core.entity_query.__wrapped__({"kind": "names", "offset": 4, "count": 1})[0]
            self.assertEqual(res_n_page["total"], 5)
            self.assertEqual(res_n_page["data"][0]["is_import"], True)
            self.assertEqual(res_n_page["data"][0]["is_function"], False)
            self.assertEqual(seg_calls, 1)
            self.assertEqual(func_calls, 1)
            self.assertEqual(import_calls, 1)

            # 4. functions: sort_by="addr" preserves address order even when
            # idautils.Functions() yields out-of-order starts (tail chunks across segments)
            stubs["idautils"].Functions = lambda: [0x1200, 0x1000, 0x1300, 0x1100]
            res_f_asc = api_core.entity_query.__wrapped__(
                {"kind": "functions", "sort_by": "addr", "descending": False, "count": 4, "fields": ["addr"]}
            )[0]
            self.assertEqual(
                [r["addr"] for r in res_f_asc["data"]],
                ["0x1000", "0x1100", "0x1200", "0x1300"],
            )
            res_f_desc = api_core.entity_query.__wrapped__(
                {"kind": "functions", "sort_by": "addr", "descending": True, "count": 2, "fields": ["addr"]}
            )[0]
            self.assertEqual([r["addr"] for r in res_f_desc["data"]], ["0x1300", "0x1200"])
            self.assertEqual(res_f_desc["total"], 4)

            # 5. list_funcs/list_globals handle explicit filter=None gracefully
            api_core.get_function = lambda ea, raise_error=True: {
                "addr": hex(ea),
                "name": f"fn_{ea:x}",
                "size": "0x20",
            }
            lf_none = api_core.list_funcs.__wrapped__({"filter": None, "count": 2})[0]
            self.assertEqual(len(lf_none["data"]), 2)
            lg_none = api_core.list_globals.__wrapped__({"filter": None, "count": 2})[0]
            self.assertEqual(len(lg_none["data"]), 2)

    def test_scan_function_body_single_pass_and_composite_wiring(self):
        with _mocked_ida_env() as stubs:
            func_items_calls = 0
            decode_calls = 0
            xref_calls = 0
            get_func_target_calls = 0
            is_loaded_calls = 0

            items_map = {
                0x1000: [0x1000, 0x1004, 0x1008],
                0x2000: [0x2000, 0x2004],
            }

            def fake_func_items(start_ea):
                nonlocal func_items_calls
                func_items_calls += 1
                return list(items_map[start_ea])

            def fake_decode_insn(insn, ea):
                nonlocal decode_calls
                decode_calls += 1
                if ea in (0x1000, 0x1004):
                    insn.itype = stubs["idaapi"].NN_call
                    insn.ops = [types.SimpleNamespace(type=stubs["idaapi"].o_imm, value=0xDEAD1234)]
                    return 5
                if ea == 0x2000:
                    insn.itype = stubs["idaapi"].NN_call
                    insn.ops = []
                    return 5
                insn.itype = 0
                insn.ops = [types.SimpleNamespace(type=stubs["idaapi"].o_imm, value=0xCAFEBABE)]
                return 4

            def fake_data_refs_from(ea):
                nonlocal xref_calls
                xref_calls += 1
                if ea in (0x1000, 0x1004, 0x2000):
                    # Both instructions reference the SAME string 0x6000 and SAME global 0x7000
                    return [0x6000, 0x7000]
                return []

            def fake_get_func(ea):
                nonlocal get_func_target_calls
                if ea in (0x1000, 0x2000):
                    return types.SimpleNamespace(start_ea=ea, end_ea=ea + 0x10)
                get_func_target_calls += 1
                return None

            def fake_is_loaded(ea):
                nonlocal is_loaded_calls
                is_loaded_calls += 1
                return ea in (0x6000, 0x7000)

            xrefs_from_calls = 0

            def fake_xrefs_from(_ea, _flags=0):
                nonlocal xrefs_from_calls
                xrefs_from_calls += 1
                return []

            stubs["idautils"].FuncItems = fake_func_items
            stubs["idautils"].DataRefsFrom = fake_data_refs_from
            stubs["idautils"].XrefsFrom = fake_xrefs_from
            stubs["idautils"].XrefsTo = lambda _ea, _f=0: []
            stubs["idautils"].CodeRefsTo = lambda _ea, _f=0: []
            stubs["idaapi"].decode_insn = fake_decode_insn
            stubs["idaapi"].get_func = fake_get_func
            stubs["idaapi"].get_func_name = lambda ea: f"fn_{ea:x}"
            stubs["idaapi"].get_name = lambda ea: f"g_{ea:x}"
            stubs["idaapi"].is_loaded = fake_is_loaded
            stubs["idaapi"].get_cmt = lambda ea, rep: "reg" if (ea == 0x1008 and not rep) else None
            stubs["idaapi"].getseg = lambda _ea: types.SimpleNamespace(name=".text")
            stubs["idaapi"].get_segm_name = lambda seg: seg.name
            stubs["idaapi"].FlowChart = lambda _f: []
            stubs["ida_funcs"].get_func_name = lambda ea: f"fn_{ea:x}"
            stubs["ida_nalt"].get_str_type = lambda ea: stubs["ida_nalt"].STRTYPE_C if ea == 0x6000 else -1
            stubs["idc"].get_strlit_contents = lambda ea: b"hello" if ea == 0x6000 else None
            stubs["idc"].get_operand_type = lambda ea, n: (
                stubs["idaapi"].o_near if (n == 0 and ea in (0x1000, 0x1004, 0x2000)) else stubs["idaapi"].o_void
            )
            stubs["idc"].get_operand_value = lambda ea, _n: 0x2000 if ea in (0x1000, 0x1004) else 0x1000
            stubs["idc"].get_name = lambda ea: f"fn_{ea:x}"
            stubs["idc"].print_insn_mnem = lambda ea: "call" if ea in (0x1000, 0x1004, 0x2000) else "mov"
            stubs["idc"].print_operand = lambda _ea, _n: "target"

            utils = importlib.import_module("ida_pro_mcp.ida_mcp.utils")
            api_comp = importlib.import_module("ida_pro_mcp.ida_mcp.api_composite")
            api_comp.decompile_function_safe = lambda _ea: ("int fn() { return 0; }", None)
            api_comp.get_prototype = lambda _f: "int fn(void)"

            # 1. Direct scan_function_body: 1 FuncItems walk, 1 decode per insn, 1 XrefsFrom per insn, deduplicated targets
            res = utils.scan_function_body(
                0x1000,
                include_strings=True,
                include_constants=True,
                include_callees=True,
                include_comments=True,
                include_assembly=True,
                include_globals=True,
            )
            self.assertEqual(func_items_calls, 1)
            self.assertEqual(decode_calls, 3)
            self.assertEqual(xref_calls, 3)
            self.assertEqual(xrefs_from_calls, 0)
            # Duplicate targets 0x6000 & 0x7000 only probed once each for globals
            self.assertEqual(is_loaded_calls, 2)
            self.assertEqual(len(res["callees"]), 1)
            self.assertEqual(res["callees"][0]["addr"], "0x2000")
            self.assertEqual(len(res["constants"]), 3)
            self.assertEqual(res["comments"], {"0x1008": {"regular": "reg"}})
            self.assertIn("fn_1000 (.text @ 0x1000):", res["assembly"])
            self.assertEqual(res["globals"], {0x6000, 0x7000})

            # 2. _analyze_function_internal walks FuncItems exactly ONCE even with include_asm=True
            func_items_calls = 0
            decode_calls = 0
            af = api_comp._analyze_function_internal(0x1000, include_asm=True)
            self.assertEqual(func_items_calls, 1)
            self.assertEqual(decode_calls, 3)
            self.assertEqual(af["strings"], ["hello"])
            self.assertEqual(af["callees"], ["fn_2000"])
            self.assertEqual(af["comments"], {"0x1008": {"regular": "reg"}})
            self.assertIsNotNone(af["assembly"])

            # 3. analyze_component walks FuncItems exactly ONCE per function
            func_items_calls = 0
            comp = api_comp.analyze_component.__wrapped__(["0x1000", "0x2000"])
            self.assertEqual(func_items_calls, 2)
            self.assertEqual(comp["string_usage"], {"hello": ["fn_1000", "fn_2000"]})
            self.assertTrue(any(g["addr"] == "0x7000" for g in comp["shared_globals"]))

    def test_bounded_xref_streaming_pagination_and_function_caching(self):
        with _mocked_ida_env() as stubs:
            stubs["ida_bytes"].is_mapped = lambda _ea: True
            stubs["ida_typeinf"].BTF_STRUCT = 1
            stubs["ida_typeinf"].get_idati = lambda: object()
            stubs["ida_typeinf"].get_udm_by_fullname = lambda _til, _name: 0
            stubs["ida_idaapi"].BADADDR = 0xFFFFFFFFFFFFFFFF

            class FakeTinfo:
                def get_named_type(self, *_args):
                    return True

                def get_udm_tid(self, _idx):
                    return 0xCAFE

            stubs["ida_typeinf"].tinfo_t = FakeTinfo

            # Group every 4 consecutive xref addresses into one enclosing function (start_ea aligned to 0x100).
            stubs["idaapi"].get_func = lambda ea: types.SimpleNamespace(
                start_ea=ea & ~0xFF, end_ea=(ea & ~0xFF) + 0x100
            )
            stubs["idaapi"].get_func_name = lambda ea: f"fn_{ea:x}"
            stubs["ida_funcs"].get_func_name = lambda ea: f"fn_{ea:x}"

            xrefs_yielded = 0

            def lazy_field_xrefs(_tid):
                nonlocal xrefs_yielded
                for i in range(5000):
                    xrefs_yielded += 1
                    # 4 xrefs per function start address
                    fn_base = 0x10000 + (i // 4) * 0x100
                    yield types.SimpleNamespace(frm=fn_base + (i % 4) * 4, iscode=True)

            stubs["idautils"].XrefsTo = lazy_field_xrefs

            api_analysis = importlib.import_module("ida_pro_mcp.ida_mcp.api_analysis")
            api_analysis.parse_address = lambda s: int(s, 0)

            get_fn_calls = 0

            def counting_get_fn(ea, raise_error=True):
                nonlocal get_fn_calls
                get_fn_calls += 1
                return {"addr": hex(ea), "name": f"fn_{ea:x}", "size": "0x100"}

            api_analysis.get_function = counting_get_fn

            # 1. xrefs_to_field default count=200 stops after 201 yielded items and caches by start_ea (50 unique funcs).
            res1 = api_analysis.xrefs_to_field.__wrapped__({"struct": "S", "field": "f"})[0]
            self.assertEqual(len(res1["xrefs"]), 200)
            self.assertEqual(res1["xref_count"], 200)
            self.assertTrue(res1["more"])
            self.assertEqual(res1["next_offset"], 200)
            self.assertEqual(xrefs_yielded, 201)
            self.assertEqual(get_fn_calls, 50)

            # 2. xrefs_to_field sequential pagination skips offset without resolving functions.
            xrefs_yielded = 0
            get_fn_calls = 0
            res2 = api_analysis.xrefs_to_field.__wrapped__(
                {"struct": "S", "field": "f", "offset": 200, "count": 8}
            )[0]
            self.assertEqual(len(res2["xrefs"]), 8)
            self.assertEqual(res2["xref_count"], 8)
            self.assertTrue(res2["more"])
            self.assertEqual(res2["next_offset"], 208)
            self.assertEqual(xrefs_yielded, 209)
            self.assertEqual(get_fn_calls, 2)
            self.assertEqual(res2["xrefs"][0]["addr"], hex(0x10000 + 50 * 0x100))

            # 3. xref_query bounds scan via max_scan, sets truncated=True, deduplicates/sorts, and caches functions.
            xq_yielded = 0

            def lazy_query_xrefs(_ea, _flags=0):
                nonlocal xq_yielded
                for i in range(5000):
                    xq_yielded += 1
                    fn_base = 0x20000 + (i // 4) * 0x100
                    yield types.SimpleNamespace(frm=fn_base + (i % 4) * 4, iscode=(i % 2 == 0))

            stubs["idautils"].XrefsTo = lazy_query_xrefs
            stubs["idautils"].XrefsFrom = lambda _ea, _f=0: iter(())

            get_fn_calls = 0
            xq_res = api_analysis.xref_query.__wrapped__(
                {"addr": "0x5000", "direction": "to", "offset": 0, "count": 8, "max_scan": 100}
            )[0]
            self.assertEqual(xq_yielded, 101)
            self.assertTrue(xq_res.get("truncated"))
            self.assertEqual(xq_res["total"], 100)
            self.assertEqual(len(xq_res["data"]), 8)
            self.assertEqual(get_fn_calls, 2)

            # 4. trace_data_flow iterates xrefs lazily and stops at _MAX_TRACE_EDGES without draining generator.
            stubs["idaapi"].is_loaded = lambda _ea: True
            stubs["idaapi"].get_name = lambda _ea: ""
            stubs["idc"].GetDisasm = lambda _ea: "nop"

            trace_yielded = 0

            def lazy_trace_xrefs(_ea, _flags=0):
                nonlocal trace_yielded
                for i in range(50_000):
                    trace_yielded += 1
                    yield types.SimpleNamespace(to=0x30000 + i * 4, frm=0x30000 + i * 4, iscode=True)

            stubs["idautils"].XrefsFrom = lazy_trace_xrefs
            api_comp = importlib.import_module("ida_pro_mcp.ida_mcp.api_composite")
            api_comp._resolve_addr = lambda s: int(s, 0)
            trace_res = api_comp.trace_data_flow.__wrapped__("0x1000", direction="forward", max_depth=2)
            self.assertEqual(len(trace_res["edges"]), api_comp._MAX_TRACE_EDGES)
            # Stops immediately once _MAX_TRACE_EDGES is reached (501 items peeked on first node, 0 on subsequent nodes).
            self.assertLessEqual(trace_yielded, api_comp._MAX_TRACE_EDGES + 1)

    def test_func_query_and_entity_query_streaming_and_bounded_heaps(self):
        with _mocked_ida_env() as stubs:
            total_funcs = 500
            func_objs = [
                types.SimpleNamespace(
                    start_ea=0x10000 + i * 0x100,
                    end_ea=0x10000 + i * 0x100 + ((i * 37) % 500 + 0x10),
                )
                for i in range(total_funcs)
            ]
            names_list = [(0x50000 + i * 0x10, f"sym_{i:04d}") for i in range(total_funcs)]

            getn_calls = 0
            nlist_ea_calls = 0
            names_iter_calls = 0

            def fake_getn_func(idx):
                nonlocal getn_calls
                getn_calls += 1
                return func_objs[idx]

            def fake_get_nlist_ea(idx):
                nonlocal nlist_ea_calls
                nlist_ea_calls += 1
                return names_list[idx][0]

            def fake_names_iter():
                nonlocal names_iter_calls
                for item in names_list:
                    names_iter_calls += 1
                    yield item

            stubs["ida_funcs"].get_func_qty = lambda: total_funcs
            stubs["ida_funcs"].getn_func = fake_getn_func
            stubs["ida_funcs"].get_func_name = lambda ea: f"fn_{ea:x}"
            stubs["ida_name"].get_nlist_size = lambda: total_funcs
            stubs["ida_name"].get_nlist_ea = fake_get_nlist_ea
            stubs["ida_name"].get_nlist_name = lambda idx: names_list[idx][1]
            stubs["idautils"].Functions = lambda: [f.start_ea for f in func_objs]
            stubs["idautils"].Names = fake_names_iter
            stubs["idaapi"].get_func = lambda ea: next((f for f in func_objs if f.start_ea == ea), None)
            stubs["idaapi"].getseg = lambda _ea: types.SimpleNamespace(name=".text")
            stubs["idaapi"].get_segm_name = lambda seg: seg.name
            stubs["ida_nalt"].get_tinfo = lambda _tif, _ea: False
            stubs["ida_nalt"].get_import_module_qty = lambda: 0
            stubs["idc"].get_item_size = lambda _ea: 8

            api_core = importlib.import_module("ida_pro_mcp.ida_mcp.api_core")
            api_core._strings_cache = [(0x80000 + i * 0x10, f"str_{i:04d}_" + "x" * (i % 20)) for i in range(total_funcs)]

            # 1. func_query unfiltered address query (asc & desc) calls getn_func ONLY count times (5 vs 500).
            getn_calls = 0
            fq_asc = api_core.func_query.__wrapped__({"offset": 10, "count": 5, "sort_by": "addr"})[0]
            self.assertEqual(getn_calls, 5)
            self.assertEqual(fq_asc["next_offset"], 15)
            self.assertEqual([r["addr"] for r in fq_asc["data"]], [hex(func_objs[i].start_ea) for i in range(10, 15)])

            getn_calls = 0
            fq_desc = api_core.func_query.__wrapped__(
                {"offset": 2, "count": 4, "sort_by": "addr", "descending": True}
            )[0]
            self.assertEqual(getn_calls, 4)
            self.assertEqual(
                [r["addr"] for r in fq_desc["data"]],
                [hex(func_objs[total_funcs - 1 - i].start_ea) for i in range(2, 6)],
            )

            # 2. func_query filtered address query stops early at offset + count + 1 matches.
            getn_calls = 0
            fq_filt = api_core.func_query.__wrapped__(
                {"min_size": 0x10, "offset": 0, "count": 5, "sort_by": "addr"}
            )[0]
            self.assertEqual(getn_calls, 6)
            self.assertEqual(fq_filt["next_offset"], 5)

            # 3. func_query sorted by size uses bounded heap and matches full sort identically.
            fq_size = api_core.func_query.__wrapped__(
                {"offset": 3, "count": 5, "sort_by": "size", "descending": True}
            )[0]
            expected_by_size = sorted(
                func_objs, key=lambda f: f.end_ea - f.start_ea, reverse=True
            )[3:8]
            self.assertEqual([r["addr"] for r in fq_size["data"]], [hex(f.start_ea) for f in expected_by_size])

            # 4. entity_query unfiltered functions & names compute total in O(1) and only fetch count items.
            getn_calls = 0
            eq_fn = api_core.entity_query.__wrapped__(
                {"kind": "functions", "offset": 20, "count": 5, "fields": ["addr", "name"]}
            )[0]
            self.assertEqual(getn_calls, 5)
            self.assertEqual(eq_fn["total"], total_funcs)
            self.assertEqual(eq_fn["next_offset"], 25)
            self.assertEqual([r["addr"] for r in eq_fn["data"]], [hex(func_objs[i].start_ea) for i in range(20, 25)])

            nlist_ea_calls = 0
            eq_nm = api_core.entity_query.__wrapped__(
                {"kind": "names", "offset": 5, "count": 3, "fields": ["addr", "name"]}
            )[0]
            self.assertEqual(nlist_ea_calls, 3)
            self.assertEqual(eq_nm["total"], total_funcs)
            self.assertEqual(eq_nm["next_offset"], 8)

            # 5. entity_query with include_total=False stops enumerating early on filtered queries.
            getn_calls = 0
            eq_early = api_core.entity_query.__wrapped__(
                {
                    "kind": "functions",
                    "filter": "fn_*",
                    "offset": 0,
                    "count": 4,
                    "include_total": False,
                    "fields": ["addr", "name"],
                }
            )[0]
            self.assertEqual(getn_calls, 5)
            self.assertEqual(eq_early["next_offset"], 4)
            self.assertNotIn("total", eq_early)

            # 6. entity_query globals with include_total=False stops Names() early.
            names_iter_calls = 0
            eq_g_early = api_core.entity_query.__wrapped__(
                {
                    "kind": "globals",
                    "offset": 0,
                    "count": 3,
                    "include_total": False,
                    "fields": ["addr", "name"],
                }
            )[0]
            self.assertEqual(names_iter_calls, 4)
            self.assertEqual(eq_g_early["next_offset"], 3)

            # 7. entity_query strings sorted by length matches full sort identically.
            eq_str = api_core.entity_query.__wrapped__(
                {"kind": "strings", "sort_by": "length", "descending": True, "offset": 2, "count": 5}
            )[0]
            expected_strs = sorted(api_core._strings_cache, key=lambda t: len(t[1]), reverse=True)[2:7]
            self.assertEqual([r["addr"] for r in eq_str["data"]], [hex(t[0]) for t in expected_strs])
            self.assertEqual(eq_str["total"], total_funcs)


class LazyDecompilerRefreshAndXrefScannerTests(unittest.TestCase):
    def test_lazy_mark_cfunc_dirty_headless_rename_entry_comments_and_open_widget(self):
        with _mocked_ida_env() as stubs:
            decompile_func_calls = 0
            dirty_eas: list[int] = []
            refresh_view_args: list[bool] = []
            refresh_ctext_calls = 0

            def fail_decompile_func(*_args, **_kwargs):
                nonlocal decompile_func_calls
                decompile_func_calls += 1
                raise AssertionError("decompile_func must not be called by refresh_decompiler_ctext")

            stubs["ida_hexrays"].init_hexrays_plugin = lambda: True
            stubs["ida_hexrays"].decompile_func = fail_decompile_func
            stubs["ida_hexrays"].mark_cfunc_dirty = lambda ea: dirty_eas.append(ea)
            stubs["ida_hexrays"].rename_lvar = lambda _ea, _old, _new: True
            # Headless idalib mode: get_current_widget returns None
            stubs["ida_kernwin"].get_current_widget = lambda: None
            stubs["ida_hexrays"].get_widget_vdui = lambda _w: None

            stubs["idaapi"].get_func = lambda ea: types.SimpleNamespace(start_ea=ea & ~0xF)
            stubs["idaapi"].get_name = lambda ea: f"sub_{ea:x}"
            stubs["idaapi"].get_flags = lambda _ea: 0
            stubs["idaapi"].is_loaded = lambda _ea: True
            stubs["ida_bytes"].get_full_flags = lambda _ea: 0
            stubs["ida_name"].is_uname = lambda _name: False
            stubs["idaapi"].get_name_ea = lambda _bad, _n: stubs["idaapi"].BADADDR
            stubs["idaapi"].set_name = lambda _ea, _name, _flags=0: True
            stubs["idaapi"].SN_CHECK = 0
            stubs["idaapi"].set_cmt = lambda _ea, _cmt, _rpt: True
            stubs["idc"].set_func_cmt = lambda _ea, _cmt, _rpt: True
            stubs["ida_dirtree"].get_std_dirtree = lambda _kind: None

            utils = importlib.import_module("ida_pro_mcp.ida_mcp.utils")
            api_modify = importlib.import_module("ida_pro_mcp.ida_mcp.api_modify")
            api_modify.parse_address = lambda s: int(s, 0)

            # 1. Headless batch rename calls mark_cfunc_dirty and zero decompile_func
            out = api_modify.rename.__wrapped__(
                {
                    "func": [
                        {"addr": "0x1000", "name": "alpha"},
                        {"addr": "0x2000", "name": "beta"},
                    ],
                    "local": [{"func_addr": "0x1000", "old": "v1", "new": "x1"}],
                }
            )
            self.assertEqual(out["summary"]["ok"], 3)
            self.assertEqual(decompile_func_calls, 0)
            self.assertEqual(dirty_eas, [0x1000, 0x2000])

            # 2. Function-entry comments call zero decompile_checked and mark dirty
            dirty_eas.clear()
            decompile_calls = 0

            def fail_decompile_checked(_ea):
                nonlocal decompile_calls
                decompile_calls += 1
                raise AssertionError("Function-entry comment should not decompile")

            api_modify.decompile_checked = fail_decompile_checked
            cmt_res = api_modify.set_comments.__wrapped__(
                [
                    {"addr": "0x1000", "comment": "entry 1"},
                    {"addr": "0x2000", "comment": "entry 2"},
                ]
            )
            self.assertEqual(cmt_res, [{"addr": "0x1000"}, {"addr": "0x2000"}])
            self.assertEqual(decompile_calls, 0)
            self.assertEqual(dirty_eas, [0x1000, 0x2000])

            # 3. Open matching pseudocode widget triggers refresh_view(True)
            dirty_eas.clear()
            fake_widget = object()
            fake_vu = types.SimpleNamespace(
                cfunc=types.SimpleNamespace(entry_ea=0x1000),
                refresh_view=lambda force: refresh_view_args.append(force),
            )
            stubs["ida_kernwin"].get_current_widget = lambda: fake_widget
            stubs["ida_hexrays"].get_widget_vdui = lambda w: fake_vu if w is fake_widget else None

            utils.refresh_decompiler_ctext(0x1000)
            self.assertEqual(dirty_eas, [0x1000])
            self.assertEqual(refresh_view_args, [True])

            # 4. Open widget for a different function or cfunc=None does not refresh view
            refresh_view_args.clear()
            utils.refresh_decompiler_ctext(0x2000)
            self.assertEqual(refresh_view_args, [])
            fake_vu.cfunc = None
            utils.refresh_decompiler_ctext(0x1000)
            self.assertEqual(refresh_view_args, [])

            # 5. Fallback to refresh_ctext() when refresh_view is unavailable
            def on_refresh_ctext():
                nonlocal refresh_ctext_calls
                refresh_ctext_calls += 1

            fake_vu_ctext = types.SimpleNamespace(
                cfunc=types.SimpleNamespace(entry_ea=0x1000),
                refresh_ctext=on_refresh_ctext,
            )
            stubs["ida_hexrays"].get_widget_vdui = lambda _w: fake_vu_ctext
            utils.refresh_decompiler_ctext(0x1000)
            self.assertEqual(refresh_ctext_calls, 1)

            # 6. Errors from mark_cfunc_dirty propagate into refresh_error
            stubs["ida_hexrays"].mark_cfunc_dirty = lambda _ea: (_ for _ in ()).throw(
                RuntimeError("dirty failed")
            )
            err_res = api_modify.set_comments.__wrapped__([{"addr": "0x1000", "comment": "x"}])
            self.assertIn("dirty failed", err_res[0]["refresh_error"])

    def test_callgraph_uses_xref_far_and_preserves_leaf_edges_at_max_depth(self):
        with _mocked_ida_env() as stubs:
            xref_flags_seen: list[int] = []
            stubs["ida_xref"].XREF_FAR = 1
            stubs["ida_xref"].fl_CN = 17
            stubs["ida_xref"].fl_CF = 16

            funcs = {
                0x1000: types.SimpleNamespace(start_ea=0x1000, end_ea=0x1010),
                0x2000: types.SimpleNamespace(start_ea=0x2000, end_ea=0x2010),
                0x3000: types.SimpleNamespace(start_ea=0x3000, end_ea=0x3010),
            }
            stubs["idaapi"].get_func = lambda ea: funcs.get(ea)
            stubs["ida_funcs"].get_func_name = lambda ea: f"fn_{ea:x}"
            stubs["idautils"].FuncItems = lambda start_ea: [start_ea]

            def fake_xrefs_from(item_ea, flags=0):
                xref_flags_seen.append(flags)
                if item_ea == 0x1000:
                    return [
                        types.SimpleNamespace(iscode=True, type=17, to=0x2000),
                        types.SimpleNamespace(iscode=False, type=1, to=0x9000),
                    ]
                if item_ea == 0x2000:
                    return [types.SimpleNamespace(iscode=True, type=16, to=0x3000)]
                return []

            stubs["idautils"].XrefsFrom = fake_xrefs_from

            api_analysis = importlib.import_module("ida_pro_mcp.ida_mcp.api_analysis")
            api_analysis.parse_address = lambda s: int(s, 0)

            res = api_analysis.callgraph.__wrapped__("0x1000", max_depth=1)[0]
            # Every callgraph XrefsFrom call must pass ida_xref.XREF_FAR
            self.assertTrue(xref_flags_seen)
            self.assertTrue(all(f == stubs["ida_xref"].XREF_FAR for f in xref_flags_seen))
            # Nodes at depth 0 and 1 are included; edge from depth 1 -> 0x3000 is preserved
            self.assertEqual([n["addr"] for n in res["nodes"]], ["0x1000", "0x2000"])
            self.assertEqual(
                [(e["from"], e["to"]) for e in res["edges"]],
                [("0x1000", "0x2000"), ("0x2000", "0x3000")],
            )


if __name__ == "__main__":
    unittest.main()
