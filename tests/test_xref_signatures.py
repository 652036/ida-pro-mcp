"""Offline unit tests for shared image scanner, top-k pruning, and scan budgets
in _sigmaker.py and api_sigmaker.py."""

from __future__ import annotations

import array
import importlib
import pathlib
import sys
import types
import unittest
from unittest import mock

_REPO_SRC = pathlib.Path(__file__).resolve().parents[1] / "src"


def _build_fake_ida(
    image: bytes,
    base_ea: int,
    xref_map: dict[int, list[int]],
    insn_len: int = 4,
    wildcard_addrs: set[int] | None = None,
    extra_seg_size: int | None = None,
):
    """Build minimal fake IDA modules supporting _sigmaker and api_sigmaker."""
    idaapi = types.ModuleType("idaapi")
    idc = types.ModuleType("idc")
    ida_funcs = types.ModuleType("ida_funcs")
    ida_kernwin = types.ModuleType("ida_kernwin")
    ida_name = types.ModuleType("ida_name")

    idaapi.BADADDR = 0xFFFFFFFFFFFFFFFF
    idaapi.IDA_SDK_VERSION = 900
    idaapi.XREF_ALL = 0
    idaapi.BIN_SEARCH_NOCASE = 0
    idaapi.BIN_SEARCH_FORWARD = 1
    idaapi.PLFM_386 = 0
    idaapi.PLFM_ARM = 1
    idaapi.PLFM_MIPS = 2
    idaapi.PLFM_PPC = 3
    idaapi.o_void = 0
    idaapi.o_reg = 1
    idaapi.o_mem = 2
    idaapi.o_phrase = 3
    idaapi.o_displ = 4
    idaapi.o_imm = 5
    idaapi.o_far = 6
    idaapi.o_near = 7
    idaapi.o_idpspec0 = 8
    idaapi.o_idpspec1 = 9
    idaapi.o_idpspec2 = 10
    idaapi.o_idpspec3 = 11
    idaapi.o_idpspec4 = 12
    idaapi.o_idpspec5 = 13

    wildcard_set = wildcard_addrs or set()

    class FakeOp:
        def __init__(self, op_type=0, offb=0):
            self.type = op_type
            self.offb = offb

    class FakeInsn:
        def __init__(self):
            self.size = insn_len
            self._ops = [FakeOp(idaapi.o_void, 0)]

        def __iter__(self):
            return iter(self._ops)

    class FakeSeg:
        def __init__(self, start_ea, end_ea):
            self.start_ea = start_ea
            self.end_ea = end_ea

    seg_end = base_ea + (extra_seg_size if extra_seg_size is not None else len(image))
    seg = FakeSeg(base_ea, seg_end)

    class FakeXrefBlk:
        def __init__(self):
            self._items: list[int] = []
            self._idx = 0
            self.frm = idaapi.BADADDR

        def first_to(self, ea, flags):
            self._items = list(xref_map.get(ea, ()))
            if not self._items:
                return False
            self._idx = 0
            self.frm = self._items[0]
            return True

        def next_to(self):
            self._idx += 1
            if self._idx >= len(self._items):
                return False
            self.frm = self._items[self._idx]
            return True

    canceled_flag = [False]
    bin_search_calls = [0]

    idaapi.insn_t = FakeInsn
    idaapi.xrefblk_t = FakeXrefBlk
    idaapi.get_kernel_version = lambda: "9.0"
    idaapi.ph_get_id = lambda: idaapi.PLFM_386
    idaapi.get_flags = lambda ea: 1 if base_ea <= ea < base_ea + len(image) else 0
    idaapi.is_code = lambda flags: bool(flags)
    idaapi.get_func = lambda ea: None
    idaapi.get_first_seg = lambda: seg
    idaapi.get_next_seg = lambda ea: None
    idaapi.get_input_file_path = lambda: "/tmp/fake.bin"
    idaapi.get_imagebase = lambda: base_ea
    idaapi.inf_get_min_ea = lambda: base_ea
    idaapi.inf_get_max_ea = lambda: base_ea + len(image)
    idaapi.user_cancelled = lambda: canceled_flag[0]
    idaapi.get_name_ea = lambda _from, _name: idaapi.BADADDR
    idaapi.get_func_name = lambda _ea: ""

    def get_bytes(ea, size):
        off = ea - base_ea
        if off < 0 or off >= len(image):
            return b""
        return image[off : off + size]

    def get_byte(ea):
        off = ea - base_ea
        return image[off] if 0 <= off < len(image) else 0

    def decode_insn(insn, ea):
        off = ea - base_ea
        if off < 0 or off + insn_len > len(image):
            return 0
        insn.size = insn_len
        if ea in wildcard_set:
            # Mark bytes [1..insn_len) as wildcarded o_mem operand
            insn._ops = [FakeOp(idaapi.o_mem, 1)]
        else:
            insn._ops = [FakeOp(idaapi.o_void, 0)]
        return insn_len

    class FakeBinpatVec:
        def __init__(self):
            self.tokens: list[tuple[int, bool]] = []

    def parse_binpat_str(vec, ea, sig_str, radix):
        toks = []
        for tok in sig_str.split():
            if tok in ("?", "??"):
                toks.append((0, True))
            else:
                toks.append((int(tok, 16), False))
        vec.tokens = toks

    def bin_search(ea, max_ea, vec, flags):
        bin_search_calls[0] += 1
        start_off = max(0, ea - base_ea)
        end_off = min(len(image), max_ea - base_ea)
        toks = vec.tokens
        m = len(toks)
        if m == 0:
            return base_ea + start_off, 0
        # Fast path when no wildcards
        if not any(w for _, w in toks):
            pat = bytes(v for v, _ in toks)
            idx = image.find(pat, start_off, end_off)
            if idx < 0:
                return idaapi.BADADDR, 0
            return base_ea + idx, 0
        # Wildcard scan
        limit = end_off - m
        for pos in range(start_off, limit + 1):
            ok = True
            for j, (val, wild) in enumerate(toks):
                if not wild and image[pos + j] != val:
                    ok = False
                    break
            if ok:
                return base_ea + pos, 0
        return idaapi.BADADDR, 0

    idaapi.get_bytes = get_bytes
    idaapi.get_byte = get_byte
    idaapi.decode_insn = decode_insn
    idaapi.compiled_binpat_vec_t = FakeBinpatVec
    idaapi.parse_binpat_str = parse_binpat_str
    idaapi.bin_search = bin_search

    ida_funcs.get_func = lambda ea: None
    ida_name.get_name_ea = lambda _from, _name: idaapi.BADADDR
    ida_kernwin.execute_sync = lambda fn, _flags: fn()
    ida_kernwin.MFF_FAST = 0
    ida_kernwin.MFF_READ = 1
    ida_kernwin.MFF_WRITE = 2

    return {
        "idaapi": idaapi,
        "idc": idc,
        "ida_funcs": ida_funcs,
        "ida_kernwin": ida_kernwin,
        "ida_name": ida_name,
    }, {
        "canceled": canceled_flag,
        "bin_search_calls": bin_search_calls,
    }


def _make_mock_simd(include_index: bool = True):
    """Pure-Python mock of _speedups.simd_scan."""

    class MockSimdSignature:
        def __init__(self, sig_str: str):
            toks = []
            for tok in sig_str.split():
                if tok in ("?", "??"):
                    toks.append((0, True))
                else:
                    toks.append((int(tok, 16), False))
            self.tokens = toks
            self.size_bytes = len(toks)

    scan_calls = [0]

    def scan_bytes(mv: memoryview, sig: MockSimdSignature) -> int:
        scan_calls[0] += 1
        data = bytes(mv)
        toks = sig.tokens
        m = len(toks)
        if m == 0:
            return 0
        if not any(w for _, w in toks):
            return data.find(bytes(v for v, _ in toks))
        for pos in range(len(data) - m + 1):
            ok = True
            for j, (val, wild) in enumerate(toks):
                if not wild and data[pos + j] != val:
                    ok = False
                    break
            if ok:
                return pos
        return -1

    def build_byte_index(mv: memoryview):
        n = len(mv)
        data = bytes(mv)
        counts = [0] * 65536
        for i in range(n - 1):
            counts[(data[i] << 8) | data[i + 1]] += 1
        heads = array.array("I", [0] * 65537)
        acc = 0
        for k in range(65536):
            heads[k] = acc
            acc += counts[k]
        heads[65536] = acc
        positions = array.array("I", [0] * (n - 1))
        cursor = array.array("I", heads[:-1])
        for i in range(n - 1):
            key = (data[i] << 8) | data[i + 1]
            pos = cursor[key]
            positions[pos] = i
            cursor[key] = pos + 1
        return heads, positions

    def refine_offsets(mv, cands, count, j, value, mask):
        n = len(mv)
        target = value & mask
        w = 0
        for r in range(count):
            c = cands[r]
            if c + j < n and (mv[c + j] & mask) == target:
                cands[w] = c
                w += 1
        return w

    ns = types.SimpleNamespace(
        Signature=MockSimdSignature,
        scan_bytes=scan_bytes,
        refine_offsets=refine_offsets,
    )
    if include_index:
        ns.build_byte_index = build_byte_index
    return ns, scan_calls


def _load_sigmaker_modules(ida_stubs: dict[str, types.ModuleType]):
    """Import _sigmaker and api_sigmaker cleanly with stubbed IDA modules."""
    if str(_REPO_SRC) not in sys.path:
        sys.path.insert(0, str(_REPO_SRC))

    saved: dict[str, types.ModuleType | None] = {}
    targets = [
        *ida_stubs.keys(),
        "ida_pro_mcp",
        "ida_pro_mcp.ida_mcp",
        "ida_pro_mcp.ida_mcp._sigmaker",
        "ida_pro_mcp.ida_mcp.api_sigmaker",
        "ida_pro_mcp.ida_mcp.rpc",
        "ida_pro_mcp.ida_mcp.sync",
        "ida_pro_mcp.ida_mcp.utils",
    ]
    for name in targets:
        saved[name] = sys.modules.get(name)

    for name, mod in ida_stubs.items():
        sys.modules[name] = mod

    # Stub parent packages so ida_mcp/__init__.py doesn't import every IDA API
    pkg = types.ModuleType("ida_pro_mcp")
    pkg.__path__ = [str(_REPO_SRC / "ida_pro_mcp")]
    sys.modules["ida_pro_mcp"] = pkg

    ida_mcp_pkg = types.ModuleType("ida_pro_mcp.ida_mcp")
    ida_mcp_pkg.__path__ = [str(_REPO_SRC / "ida_pro_mcp" / "ida_mcp")]
    sys.modules["ida_pro_mcp.ida_mcp"] = ida_mcp_pkg

    # Minimal rpc, sync, utils stubs for api_sigmaker
    rpc_stub = types.ModuleType("ida_pro_mcp.ida_mcp.rpc")
    rpc_stub.tool = lambda fn: fn
    rpc_stub.ToolErrorResult = dict
    sys.modules["ida_pro_mcp.ida_mcp.rpc"] = rpc_stub

    sync_stub = types.ModuleType("ida_pro_mcp.ida_mcp.sync")
    sync_stub.idasync = lambda fn: fn
    sys.modules["ida_pro_mcp.ida_mcp.sync"] = sync_stub

    utils_stub = types.ModuleType("ida_pro_mcp.ida_mcp.utils")
    utils_stub.parse_address = lambda s: int(s, 0)
    utils_stub.normalize_list_input = lambda x: [x] if isinstance(x, str) else list(x)
    sys.modules["ida_pro_mcp.ida_mcp.utils"] = utils_stub

    sys.modules.pop("ida_pro_mcp.ida_mcp._sigmaker", None)
    sys.modules.pop("ida_pro_mcp.ida_mcp.api_sigmaker", None)

    sm = importlib.import_module("ida_pro_mcp.ida_mcp._sigmaker")
    api = importlib.import_module("ida_pro_mcp.ida_mcp.api_sigmaker")

    def cleanup():
        for name, old in saved.items():
            if old is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = old

    return sm, api, cleanup


def _build_test_image(
    num_xrefs: int = 60,
    short_count: int = 8,
    base_ea: int = 0x10000000,
    long_prefix_len: int = 64,
):
    """Build a synthetic image where `short_count` xrefs become unique at 8 bytes
    and the remaining xrefs share a `long_prefix_len`-byte prefix so they need
    `long_prefix_len + 4` bytes to become unique."""
    size = 0x40000
    buf = bytearray(b"\x90" * size)
    common_prefix = bytes(((i * 29 + 7) & 0xFF) for i in range(long_prefix_len))
    buf[0x200 : 0x200 + long_prefix_len] = common_prefix

    xrefs: list[int] = []
    start_off = 0x1000
    stride = 256
    for idx in range(num_xrefs):
        off = start_off + idx * stride
        xrefs.append(base_ea + off)
        if idx < short_count:
            tag = (0xA1000000 + idx).to_bytes(4, "little")
            buf[off : off + 8] = b"\x55\x48\x89\xe5" + tag
        else:
            tag = (0xB1000000 + idx).to_bytes(4, "little")
            buf[off : off + long_prefix_len] = common_prefix
            buf[off + long_prefix_len : off + long_prefix_len + 4] = tag
    return bytes(buf), xrefs


class TestXrefSignaturesOptimization(unittest.TestCase):
    def test_single_load_and_no_count_prescan_on_simd(self):
        base_ea = 0x10000000
        target_ea = base_ea + 0x100
        image, xrefs = _build_test_image(num_xrefs=60, short_count=8, base_ea=base_ea)
        stubs, _ = _build_fake_ida(image, base_ea, {target_ea: xrefs})
        sm, api, cleanup = _load_sigmaker_modules(stubs)
        self.addCleanup(cleanup)

        mock_simd, simd_scan_calls = _make_mock_simd(include_index=True)
        sm.SIMD_SPEEDUP_AVAILABLE = True
        sm.simd_scan = mock_simd
        sm._SimdSignature = mock_simd.Signature
        sm._simd_scan_bytes = mock_simd.scan_bytes

        load_calls = 0
        clear_calls = 0
        orig_load = sm.InMemoryBuffer.load
        orig_clear = sm.InMemoryBuffer.clear

        @classmethod
        def tracked_load(cls, *args, **kwargs):
            nonlocal load_calls
            load_calls += 1
            return orig_load.__func__(cls, *args, **kwargs)

        def tracked_clear(self):
            nonlocal clear_calls
            clear_calls += 1
            return orig_clear(self)

        with (
            mock.patch.object(sm.InMemoryBuffer, "load", tracked_load),
            mock.patch.object(sm.InMemoryBuffer, "clear", tracked_clear),
            mock.patch.object(
                sm.XrefFinder,
                "count_code_xrefs_to",
                side_effect=AssertionError("count_code_xrefs_to must not be called"),
            ),
        ):
            results = api.find_xref_signatures(hex(target_ea), top=5, max_length=250)

        self.assertEqual(load_calls, 1)
        self.assertEqual(clear_calls, 1)
        self.assertEqual(simd_scan_calls[0], 0)  # seeded via _ByteIndex
        self.assertEqual(len(results), 1)
        entry = results[0]
        self.assertEqual(len(entry["signatures"]), 5)
        self.assertEqual([s["length"] for s in entry["signatures"]], [8, 8, 8, 8, 8])
        self.assertNotIn("truncated", entry)
        self.assertNotIn("scanned_xrefs", entry)

    def test_batch_addresses_share_single_buffer_and_index(self):
        base_ea = 0x10000000
        target_a = base_ea + 0x100
        target_b = base_ea + 0x120
        image, xrefs = _build_test_image(num_xrefs=40, short_count=12, base_ea=base_ea)
        stubs, _ = _build_fake_ida(
            image, base_ea, {target_a: xrefs[:20], target_b: xrefs[20:]}
        )
        sm, api, cleanup = _load_sigmaker_modules(stubs)
        self.addCleanup(cleanup)

        mock_simd, _ = _make_mock_simd(include_index=True)
        sm.SIMD_SPEEDUP_AVAILABLE = True
        sm.simd_scan = mock_simd
        sm._SimdSignature = mock_simd.Signature
        sm._simd_scan_bytes = mock_simd.scan_bytes

        load_calls = 0
        clear_calls = 0
        orig_load = sm.InMemoryBuffer.load
        orig_clear = sm.InMemoryBuffer.clear

        @classmethod
        def tracked_load(cls, *args, **kwargs):
            nonlocal load_calls
            load_calls += 1
            return orig_load.__func__(cls, *args, **kwargs)

        def tracked_clear(self):
            nonlocal clear_calls
            clear_calls += 1
            return orig_clear(self)

        with (
            mock.patch.object(sm.InMemoryBuffer, "load", tracked_load),
            mock.patch.object(sm.InMemoryBuffer, "clear", tracked_clear),
        ):
            results = api.find_xref_signatures(
                [hex(target_a), hex(target_b)], top=5, max_length=250
            )

        self.assertEqual(load_calls, 1)
        self.assertEqual(clear_calls, 1)
        self.assertEqual(len(results), 2)
        self.assertEqual(len(results[0]["signatures"]), 5)
        self.assertEqual(len(results[1]["signatures"]), 5)

    def test_shared_buffer_without_index_uses_find_all_offsets_without_reload(self):
        base_ea = 0x10000000
        target_ea = base_ea + 0x100
        image, xrefs = _build_test_image(num_xrefs=10, short_count=10, base_ea=base_ea)
        stubs, _ = _build_fake_ida(image, base_ea, {target_ea: xrefs})
        sm, _, cleanup = _load_sigmaker_modules(stubs)
        self.addCleanup(cleanup)

        mock_simd, simd_scan_calls = _make_mock_simd(include_index=False)
        sm.SIMD_SPEEDUP_AVAILABLE = True
        sm.simd_scan = mock_simd
        sm._SimdSignature = mock_simd.Signature
        sm._simd_scan_bytes = mock_simd.scan_bytes

        load_calls = 0
        orig_load = sm.InMemoryBuffer.load

        @classmethod
        def tracked_load(cls, *args, **kwargs):
            nonlocal load_calls
            load_calls += 1
            return orig_load.__func__(cls, *args, **kwargs)

        cfg = sm.SigMakerConfig(
            output_format=sm.SignatureType.IDA,
            wildcard_operands=False,
            continue_outside_of_function=True,
            wildcard_optimized=False,
            ask_longer_signature=False,
            print_top_x=5,
            max_single_signature_length=250,
            max_xref_signature_length=250,
        )
        finder = sm.XrefFinder()
        with mock.patch.object(sm.InMemoryBuffer, "load", tracked_load):
            res = finder.find_xrefs(target_ea, cfg)

        self.assertEqual(load_calls, 1)
        self.assertGreater(simd_scan_calls[0], 0)
        self.assertEqual(len(res.signatures), 10)
        self.assertFalse(res.truncated)

    def test_topk_length_pruning_shrinks_max_single_signature_length(self):
        base_ea = 0x10000000
        target_ea = base_ea + 0x100
        image, xrefs = _build_test_image(
            num_xrefs=25, short_count=5, base_ea=base_ea, long_prefix_len=120
        )
        stubs, _ = _build_fake_ida(image, base_ea, {target_ea: xrefs})
        sm, _, cleanup = _load_sigmaker_modules(stubs)
        self.addCleanup(cleanup)
        sm.SIMD_SPEEDUP_AVAILABLE = False

        seen_limits: list[int] = []
        orig_generate = sm.UniqueSignatureGenerator.generate

        def spy_generate(self, ea, cfg, *args, **kwargs):
            seen_limits.append(cfg.max_single_signature_length)
            return orig_generate(self, ea, cfg, *args, **kwargs)

        cfg = sm.SigMakerConfig(
            output_format=sm.SignatureType.IDA,
            wildcard_operands=False,
            continue_outside_of_function=True,
            wildcard_optimized=False,
            ask_longer_signature=False,
            print_top_x=5,
            max_single_signature_length=250,
            max_xref_signature_length=250,
        )
        finder = sm.XrefFinder()
        with mock.patch.object(sm.UniqueSignatureGenerator, "generate", spy_generate):
            res = finder.find_xrefs(target_ea, cfg)

        # First 5 xrefs see limit 250; once 5 matches of length 8 are found,
        # all remaining 20 xrefs see max_single_signature_length == 8 and abort early.
        self.assertEqual(seen_limits[:5], [250, 250, 250, 250, 250])
        self.assertTrue(all(limit <= 8 for limit in seen_limits[5:]))
        self.assertEqual(len(res.signatures), 5)
        self.assertEqual([len(g.signature) for g in res.signatures], [8, 8, 8, 8, 8])

    def test_topk_tie_breaking_keeps_fewer_wildcards_at_same_length(self):
        base_ea = 0x10000000
        target_ea = base_ea + 0x100
        image, xrefs = _build_test_image(num_xrefs=4, short_count=4, base_ea=base_ea)
        # First 2 xrefs have wildcarded first instruction (3 wildcards),
        # while xrefs 2 and 3 have 0 wildcards — all length 8.
        wildcard_addrs = {xrefs[0], xrefs[1]}
        stubs, _ = _build_fake_ida(
            image, base_ea, {target_ea: xrefs}, wildcard_addrs=wildcard_addrs
        )
        sm, _, cleanup = _load_sigmaker_modules(stubs)
        self.addCleanup(cleanup)
        sm.SIMD_SPEEDUP_AVAILABLE = False

        cfg = sm.SigMakerConfig(
            output_format=sm.SignatureType.IDA,
            wildcard_operands=True,
            continue_outside_of_function=True,
            wildcard_optimized=False,
            ask_longer_signature=False,
            print_top_x=2,
            max_single_signature_length=250,
            max_xref_signature_length=250,
        )
        res = sm.XrefFinder().find_xrefs(target_ea, cfg)
        self.assertEqual(len(res.signatures), 4)
        # Top 2 must be the 0-wildcard candidates (xrefs[2], xrefs[3])
        top2_addrs = {int(g.address) for g in res.signatures[:2]}
        self.assertEqual(top2_addrs, {xrefs[2], xrefs[3]})

    def test_max_xrefs_cap_truncates_and_sets_metadata(self):
        base_ea = 0x10000000
        target_ea = base_ea + 0x100
        image, xrefs = _build_test_image(num_xrefs=30, short_count=30, base_ea=base_ea)
        stubs, _ = _build_fake_ida(image, base_ea, {target_ea: xrefs})
        sm, api, cleanup = _load_sigmaker_modules(stubs)
        self.addCleanup(cleanup)
        sm.SIMD_SPEEDUP_AVAILABLE = False

        results = api.find_xref_signatures(
            hex(target_ea), top=5, max_length=250, max_xrefs=10
        )
        self.assertEqual(len(results), 1)
        entry = results[0]
        self.assertTrue(entry["truncated"])
        self.assertEqual(entry["scanned_xrefs"], 10)
        self.assertEqual(entry["total_xrefs"], 10)
        self.assertEqual(len(entry["signatures"]), 5)

    def test_timeout_budget_stops_early_and_marks_truncated(self):
        base_ea = 0x10000000
        target_ea = base_ea + 0x100
        image, xrefs = _build_test_image(num_xrefs=50, short_count=50, base_ea=base_ea)
        stubs, _ = _build_fake_ida(image, base_ea, {target_ea: xrefs})
        sm, api, cleanup = _load_sigmaker_modules(stubs)
        self.addCleanup(cleanup)
        sm.SIMD_SPEEDUP_AVAILABLE = False

        # Simulate monotonic clock advancing past deadline after a few calls
        clock = [100.0]

        def fake_monotonic():
            val = clock[0]
            clock[0] += 0.2
            return val

        with (
            mock.patch.object(sm.time, "monotonic", side_effect=fake_monotonic),
            mock.patch.object(api.time, "monotonic", side_effect=fake_monotonic),
        ):
            results = api.find_xref_signatures(
                hex(target_ea), top=5, max_length=250, max_xrefs=50, timeout_sec=1.0
            )

        entry = results[0]
        self.assertTrue(entry["truncated"])
        self.assertLess(entry["scanned_xrefs"], 50)
        self.assertGreater(len(entry["signatures"]), 0)

    def test_user_canceled_stops_early_and_marks_truncated(self):
        base_ea = 0x10000000
        target_ea = base_ea + 0x100
        image, xrefs = _build_test_image(num_xrefs=20, short_count=20, base_ea=base_ea)
        stubs, _ = _build_fake_ida(image, base_ea, {target_ea: xrefs})
        sm, _, cleanup = _load_sigmaker_modules(stubs)
        self.addCleanup(cleanup)
        sm.SIMD_SPEEDUP_AVAILABLE = False

        calls = 0

        def cancel_after_three():
            nonlocal calls
            calls += 1
            return calls > 8

        stubs["idaapi"].user_cancelled = cancel_after_three

        cfg = sm.SigMakerConfig(
            output_format=sm.SignatureType.IDA,
            wildcard_operands=False,
            continue_outside_of_function=True,
            wildcard_optimized=False,
            ask_longer_signature=False,
        )
        res = sm.XrefFinder().find_xrefs(target_ea, cfg)
        self.assertTrue(res.truncated)
        self.assertLess(res.scanned_xrefs, 20)

    def test_memory_cap_skips_in_memory_buffer_and_uses_native_bin_search(self):
        base_ea = 0x10000000
        target_ea = base_ea + 0x100
        image, xrefs = _build_test_image(num_xrefs=10, short_count=10, base_ea=base_ea)
        # Pretend segment size is 1 GiB (> 512 MiB default cap)
        stubs, state = _build_fake_ida(
            image, base_ea, {target_ea: xrefs}, extra_seg_size=1024 * 1024 * 1024
        )
        sm, api, cleanup = _load_sigmaker_modules(stubs)
        self.addCleanup(cleanup)

        mock_simd, simd_scan_calls = _make_mock_simd(include_index=True)
        sm.SIMD_SPEEDUP_AVAILABLE = True
        sm.simd_scan = mock_simd
        sm._SimdSignature = mock_simd.Signature
        sm._simd_scan_bytes = mock_simd.scan_bytes

        with mock.patch.object(
            sm.InMemoryBuffer,
            "load",
            side_effect=AssertionError("InMemoryBuffer.load must be skipped above cap"),
        ):
            results = api.find_xref_signatures(hex(target_ea), top=5, max_length=250)

        self.assertEqual(simd_scan_calls[0], 0)
        self.assertGreater(state["bin_search_calls"][0], 0)
        self.assertEqual(len(results[0]["signatures"]), 5)

    def test_zero_xrefs_does_not_load_in_memory_buffer_directly(self):
        base_ea = 0x10000000
        target_ea = base_ea + 0x100
        image, _ = _build_test_image(num_xrefs=0, short_count=0, base_ea=base_ea)
        stubs, _ = _build_fake_ida(image, base_ea, {})
        sm, _, cleanup = _load_sigmaker_modules(stubs)
        self.addCleanup(cleanup)

        mock_simd, _ = _make_mock_simd(include_index=True)
        sm.SIMD_SPEEDUP_AVAILABLE = True
        sm.simd_scan = mock_simd

        cfg = sm.SigMakerConfig(
            output_format=sm.SignatureType.IDA,
            wildcard_operands=False,
            continue_outside_of_function=True,
            wildcard_optimized=False,
        )
        with mock.patch.object(
            sm.InMemoryBuffer,
            "load",
            side_effect=AssertionError("must not load buffer when 0 xrefs"),
        ):
            res = sm.XrefFinder().find_xrefs(target_ea, cfg)

        self.assertEqual(res.signatures, [])
        self.assertEqual(res.scanned_xrefs, 0)
        self.assertFalse(res.truncated)


if __name__ == "__main__":
    unittest.main()
