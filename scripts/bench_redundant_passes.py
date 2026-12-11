"""Repeatable synthetic microbenchmark comparing before/after call counts and wall-clock runtime.

Measures:
- type_query on 5,000 synthetic local types (page of 50 with members + relationships)
- search_structs on 5,000 synthetic local types
- func_profile on 10,000 synthetic functions (page of 50, ascending addr order)
- survey_binary on 10,000 synthetic functions (standard mode, single-pass vs legacy 3-pass)

Run:
    python3 scripts/bench_redundant_passes.py
"""

from __future__ import annotations

import importlib
import pathlib
import sys
import time
import types

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO_ROOT / "tests"))

from test_perf_and_fixes import _mocked_ida_env  # noqa: E402


def bench_types(num_types: int = 5_000, page_size: int = 50) -> None:
    with _mocked_ida_env() as stubs:
        counts = {"type_kind": 0, "get_udt_details": 0, "str_tif": 0}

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
            def __init__(self, name: str, byte_off: int):
                self.name = name
                self._byte_off = byte_off
                self.type = FakeMemberType("uint64_t", 8)

            def begin(self):
                return self._byte_off * 8

        shared_members = [FakeMember(f"m{j}", j * 8) for j in range(6)]

        class FakeUdtData(list):
            def __init__(self):
                super().__init__()
                self.is_union = False

            def size(self):
                return len(self)

        names = [f"Struct_{i:05d}" for i in range(1, num_types + 1)]

        class FakeTinfo:
            def __init__(self):
                self._idx = -1

            def get_numbered_type(self, _til, ordinal):
                if 1 <= ordinal <= num_types:
                    self._idx = ordinal - 1
                    return True
                return False

            def get_type_name(self):
                return names[self._idx]

            def get_size(self):
                return 48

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

            def get_udt_details(self, udt_data):
                counts["get_udt_details"] += 1
                udt_data.is_union = (self._idx % 10 == 0)
                udt_data.extend(shared_members)
                return True

            def __str__(self):
                counts["str_tif"] += 1
                return f"struct {names[self._idx]} {{ ... }};"

        stubs["ida_typeinf"].tinfo_t = FakeTinfo
        stubs["ida_typeinf"].udt_type_data_t = FakeUdtData
        stubs["ida_typeinf"].get_ordinal_limit = lambda: num_types + 1

        api_types = importlib.import_module("ida_pro_mcp.ida_mcp.api_types")
        orig_type_kind = api_types._type_kind

        def counting_type_kind(tif):
            counts["type_kind"] += 1
            return orig_type_kind(tif)

        api_types._type_kind = counting_type_kind

        # Benchmark optimized type_query
        t0 = time.perf_counter()
        res = api_types.type_query.__wrapped__(
            {
                "kind": "struct",
                "offset": 0,
                "count": page_size,
                "include_decl": True,
                "include_members": True,
                "include_relationships": True,
            }
        )
        t_after = (time.perf_counter() - t0) * 1000.0
        after_counts = dict(counts)
        assert len(res[0]["data"]) == page_size

        # Simulate pre-optimization baseline (recomputes _type_kind + materializes all matching rows)
        counts["type_kind"] = counts["get_udt_details"] = counts["str_tif"] = 0
        t0 = time.perf_counter()
        catalog = []
        for ordinal in range(1, num_types + 1):
            tif = FakeTinfo()
            if tif.get_numbered_type(None, ordinal):
                catalog.append(
                    {
                        "ordinal": ordinal,
                        "name": tif.get_type_name(),
                        "size": tif.get_size(),
                        "kind": counting_type_kind(tif),
                        "_tif": tif,
                    }
                )
        filtered = [r for r in catalog if api_types._type_matches_kind("struct", r["_tif"])]
        filtered.sort(key=lambda r: r["name"].lower())
        materialized = []
        for row in filtered:
            tif = row["_tif"]
            _ = str(tif)
            u1 = FakeUdtData()
            tif.get_udt_details(u1)
            u2 = FakeUdtData()
            tif.get_udt_details(u2)
            materialized.append(row)
        _ = materialized[:page_size]
        t_before = (time.perf_counter() - t0) * 1000.0
        before_counts = dict(counts)

        print(f"[type_query ({num_types} types, page={page_size})]")
        print(f"  before: {t_before:7.2f} ms | calls={before_counts}")
        print(f"  after : {t_after:7.2f} ms | calls={after_counts}")

        # Benchmark search_structs
        counts["get_udt_details"] = 0
        t0 = time.perf_counter()
        found = api_types.search_structs.__wrapped__("struct_")
        t_search = (time.perf_counter() - t0) * 1000.0
        print(f"[search_structs ({num_types} matches)]")
        print(f"  before: get_udt_details={len(found) * 2}")
        print(f"  after : get_udt_details={counts['get_udt_details']} ({t_search:.2f} ms)")


def bench_functions(num_funcs: int = 10_000, page_size: int = 50) -> None:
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
        stubs["ida_ida"].inf_get_max_ea = lambda: 0x400000 + num_funcs * 0x40
        stubs["ida_ida"].inf_get_omin_ea = lambda: 0x400000
        stubs["ida_ida"].inf_get_omax_ea = lambda: 0x400000 + num_funcs * 0x40
        stubs["ida_ida"].inf_is_be = lambda: False
        stubs["ida_nalt"].get_root_filename = lambda: "bench.bin"
        stubs["ida_nalt"].get_import_module_qty = lambda: 0
        stubs["ida_segment"].get_segm_qty = lambda: 0
        stubs["idautils"].Segments = list
        stubs["idautils"].peutils_t = lambda: types.SimpleNamespace(header=lambda: b"")

        func_eas = [0x400000 + i * 0x40 for i in range(num_funcs)]
        funcs_map = {
            ea: types.SimpleNamespace(
                start_ea=ea,
                end_ea=ea + 0x30,
                flags=1 if (i % 20 == 0) else 0,
                size=lambda: 0x30,
            )
            for i, ea in enumerate(func_eas)
        }
        names_map = {
            ea: (f"sub_{ea:x}" if i % 3 == 0 else f"fn_{i:05d}")
            for i, ea in enumerate(func_eas)
        }

        counts = {"functions_yielded": 0, "get_func": 0, "XrefsTo": 0, "FuncItems": 0}

        def fake_functions():
            for ea in func_eas:
                counts["functions_yielded"] += 1
                yield ea

        def fake_get_func(ea):
            counts["get_func"] += 1
            return funcs_map.get(ea)

        def fake_xrefs_to(ea, _flags=0):
            counts["XrefsTo"] += 1
            if ea > 0x400000:
                yield types.SimpleNamespace(frm=ea - 0x40, type=17)

        def fake_func_items(ea):
            counts["FuncItems"] += 1
            return (ea, ea + 4, ea + 8)

        stubs["idautils"].Functions = fake_functions
        stubs["idautils"].FuncItems = fake_func_items
        stubs["idautils"].XrefsTo = fake_xrefs_to
        stubs["idautils"].XrefsFrom = lambda _ea, _f=0: ()
        stubs["idautils"].CodeRefsFrom = lambda _ea, _f=0: ()
        stubs["idautils"].CodeRefsTo = lambda _ea, _f=0: ()
        stubs["idaapi"].get_func = fake_get_func
        stubs["idaapi"].get_name = lambda ea: names_map.get(ea, "")
        stubs["idaapi"].FlowChart = lambda _fn: (object(),)
        stubs["idaapi"].decode_insn = lambda _insn, _ea: 0
        stubs["ida_funcs"].get_func_name = lambda ea: names_map.get(ea, "")
        stubs["ida_nalt"].get_tinfo = lambda _tif, _ea: False
        stubs["idc"].get_idb_path = lambda: "/tmp/bench.idb"
        stubs["idc"].get_name = lambda ea, _flags=0: names_map.get(ea, "")

        # 1) func_profile benchmark
        api_analysis = importlib.import_module("ida_pro_mcp.ida_mcp.api_analysis")
        t0 = time.perf_counter()
        prof_res = api_analysis.func_profile.__wrapped__({"offset": 0, "count": page_size})
        t_prof = (time.perf_counter() - t0) * 1000.0
        assert len(prof_res[0]["data"]) == page_size
        print(f"[func_profile ({num_funcs} funcs, page={page_size})]")
        print(
            f"  before: functions_yielded={num_funcs}, FuncItems={page_size * 4}"
        )
        print(
            f"  after : functions_yielded={counts['functions_yielded']}, "
            f"FuncItems={counts['FuncItems']} ({t_prof:.2f} ms)"
        )

        # 2) survey_binary benchmark: single-pass vs legacy 3-pass helpers
        api_survey = importlib.import_module("ida_pro_mcp.ida_mcp.api_survey")
        api_survey._get_strings_cache = lambda: []

        for k in counts:
            counts[k] = 0
        t0 = time.perf_counter()
        _ = api_survey.survey_binary.__wrapped__(detail_level="standard")
        t_survey_after = (time.perf_counter() - t0) * 1000.0
        after_survey_counts = dict(counts)

        for k in counts:
            counts[k] = 0
        t0 = time.perf_counter()
        _ = api_survey._build_statistics(func_eas, 0, 0)
        _ = api_survey._build_interesting_functions(func_eas, False)
        _ = api_survey._build_call_graph_summary(func_eas)
        t_survey_before = (time.perf_counter() - t0) * 1000.0
        before_survey_counts = dict(counts)

        print(f"[survey_binary ({num_funcs} funcs, standard)]")
        print(f"  before (3-pass): {t_survey_before:7.2f} ms | calls={before_survey_counts}")
        print(f"  after  (1-pass): {t_survey_after:7.2f} ms | calls={after_survey_counts}")


if __name__ == "__main__":
    bench_types()
    bench_functions()
