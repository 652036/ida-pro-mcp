"""Offline unit tests for O(1) Hex-Rays cache clear in force_recompile."""

import importlib
import json
import sys
import types
import unittest
from contextlib import contextmanager

from test_perf_and_fixes import _make_ida_stubs


@contextmanager
def _import_api_modify_with_stubs(
    func_qty: int = 42,
    funcs_by_ea: dict[int, tuple[int, str]] | None = None,
    clear_error: Exception | None = None,
):
    """Import api_modify with stubbed IDA modules and call tracking."""
    stubs = _make_ida_stubs()
    calls = {
        "clear_cached_cfuncs": 0,
        "functions": 0,
        "get_func_qty": 0,
        "mark_cfunc_dirty": [],
    }
    funcs_map = funcs_by_ea or {
        0x401000: (0x401000, "sub_401000"),
        0x401050: (0x401050, "sub_401050"),
    }

    def _clear_cached_cfuncs():
        calls["clear_cached_cfuncs"] += 1
        if clear_error is not None:
            raise clear_error

    def _functions():
        calls["functions"] += 1
        raise AssertionError("idautils.Functions() should not be iterated on invalidate_all")

    def _get_func_qty():
        calls["get_func_qty"] += 1
        return func_qty

    def _get_func(ea):
        if ea in funcs_map:
            start_ea, _ = funcs_map[ea]
            return types.SimpleNamespace(start_ea=start_ea)
        return None

    def _get_func_name(ea):
        entry = funcs_map.get(ea)
        return entry[1] if entry else ""

    def _mark_cfunc_dirty(ea):
        calls["mark_cfunc_dirty"].append(ea)

    stubs["ida_hexrays"].clear_cached_cfuncs = _clear_cached_cfuncs
    stubs["ida_hexrays"].mark_cfunc_dirty = _mark_cfunc_dirty
    stubs["idautils"].Functions = _functions
    stubs["ida_funcs"].get_func_qty = _get_func_qty
    stubs["ida_funcs"].get_func = _get_func
    stubs["ida_funcs"].get_func_name = _get_func_name
    stubs["ida_kernwin"].execute_sync = lambda fn, _flags: fn()
    stubs["ida_kernwin"].MFF_FAST = 0
    stubs["ida_kernwin"].MFF_READ = 1
    stubs["ida_kernwin"].MFF_WRITE = 2
    stubs["ida_kernwin"].MFF_NOWAIT = 4
    stubs["ida_kernwin"].is_msg_inited = lambda: True

    saved = {}
    for name, mod in stubs.items():
        saved[name] = sys.modules.get(name)
        sys.modules[name] = mod

    saved_ida_mcp = {}
    for mod_name in list(sys.modules):
        if mod_name.startswith("ida_pro_mcp.ida_mcp"):
            saved_ida_mcp[mod_name] = sys.modules.pop(mod_name)

    try:
        api_modify = importlib.import_module("ida_pro_mcp.ida_mcp.api_modify")
        fn = getattr(api_modify.force_recompile, "__wrapped__", api_modify.force_recompile)
        yield fn, calls
    finally:
        for mod_name in list(sys.modules):
            if mod_name.startswith("ida_pro_mcp.ida_mcp"):
                del sys.modules[mod_name]
        sys.modules.update(saved_ida_mcp)
        for name, old in saved.items():
            if old is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = old


class TestForceRecompileO1CacheClear(unittest.TestCase):
    def test_no_args_clears_cache_in_o1_without_scanning_functions(self):
        with _import_api_modify_with_stubs(func_qty=100_000) as (fn, calls):
            result = fn()

        self.assertEqual(calls["clear_cached_cfuncs"], 1)
        self.assertEqual(calls["get_func_qty"], 1)
        self.assertEqual(calls["functions"], 0)
        self.assertEqual(calls["mark_cfunc_dirty"], [])
        self.assertEqual(
            result,
            {
                "summary": {"total": 100_000, "ok": 100_000, "failed": 0, "all": True},
                "results": [],
            },
        )
        self.assertLess(len(json.dumps(result)), 100)

    def test_empty_list_clears_cache_in_o1_without_scanning_functions(self):
        with _import_api_modify_with_stubs(func_qty=25) as (fn, calls):
            result = fn([])

        self.assertEqual(calls["clear_cached_cfuncs"], 1)
        self.assertEqual(calls["get_func_qty"], 1)
        self.assertEqual(calls["functions"], 0)
        self.assertEqual(calls["mark_cfunc_dirty"], [])
        self.assertEqual(
            result,
            {
                "summary": {"total": 25, "ok": 25, "failed": 0, "all": True},
                "results": [],
            },
        )

    def test_empty_idb_returns_zero_counts(self):
        with _import_api_modify_with_stubs(func_qty=0) as (fn, calls):
            result = fn()

        self.assertEqual(calls["clear_cached_cfuncs"], 1)
        self.assertEqual(
            result,
            {
                "summary": {"total": 0, "ok": 0, "failed": 0, "all": True},
                "results": [],
            },
        )

    def test_clear_cached_cfuncs_exception_reported_in_summary_and_results(self):
        with _import_api_modify_with_stubs(
            func_qty=12, clear_error=RuntimeError("Hex-Rays unavailable")
        ) as (fn, calls):
            result = fn()

        self.assertEqual(calls["clear_cached_cfuncs"], 1)
        self.assertEqual(calls["functions"], 0)
        self.assertEqual(
            result["summary"],
            {"total": 12, "ok": 0, "failed": 12, "all": True},
        )
        self.assertEqual(len(result["results"]), 1)
        self.assertFalse(result["results"][0]["ok"])
        self.assertIn("Hex-Rays unavailable", result["results"][0]["error"])

    def test_targeted_items_preserve_per_function_behavior(self):
        with _import_api_modify_with_stubs(func_qty=100) as (fn, calls):
            result = fn([{"addr": "0x401000"}, {"addr": "0x401050"}])

        self.assertEqual(calls["clear_cached_cfuncs"], 0)
        self.assertEqual(calls["functions"], 0)
        self.assertEqual(calls["mark_cfunc_dirty"], [0x401000, 0x401050])
        self.assertEqual(
            result["summary"],
            {"total": 2, "ok": 2, "failed": 0, "all": False},
        )
        self.assertEqual(
            result["results"],
            [
                {"addr": "0x401000", "name": "sub_401000", "ok": True},
                {"addr": "0x401050", "name": "sub_401050", "ok": True},
            ],
        )

    def test_single_dict_item_and_invalid_addr_skipped(self):
        with _import_api_modify_with_stubs(func_qty=100) as (fn, calls):
            single = fn({"addr": "0x401000"})
            invalid = fn([{"addr": "0xffffff00"}])

        self.assertEqual(calls["clear_cached_cfuncs"], 0)
        self.assertEqual(calls["mark_cfunc_dirty"], [0x401000])
        self.assertEqual(single["summary"], {"total": 1, "ok": 1, "failed": 0, "all": False})
        self.assertEqual(invalid["summary"], {"total": 0, "ok": 0, "failed": 0, "all": False})
        self.assertEqual(invalid["results"], [])


if __name__ == "__main__":
    unittest.main()
