"""Core API Functions - IDB metadata and basic queries"""

import heapq
import logging
import os
import re
import sys
import time
from typing import Annotated, Any, NotRequired, TypedDict

import ida_auto
import idaapi
import ida_funcs
import ida_hexrays
import ida_kernwin
import ida_lines
import ida_name
import ida_segment
import idautils
import ida_loader
import ida_nalt
import ida_typeinf
import idc

from .mainthread import get_pump
from .rpc import ToolErrorResult, tool
from .sync import idasync, get_tool_deadline
from .utils import (
    ConvertedNumber,
    EntityQuery,
    Function,
    FunctionQuery,
    Global,
    Import,
    ListQuery,
    NumberConversion,
    Page,
    ImportQuery,
    compile_pattern_matcher,
    compile_safe_regex,
    get_function,
    invalidate_file_hash_cache,
    normalize_dict_list,
    normalize_list_input,
    parse_address,
    paginate,
    pattern_filter,
    resolve_page_bounds,
)


logger = logging.getLogger(__name__)


class ServerHealthResult(TypedDict, total=False):
    status: str
    uptime_sec: float
    idb_path: str | None
    module: str
    input_path: str
    imagebase: str
    auto_analysis_ready: bool | None
    hexrays_ready: bool
    strings_cache_ready: bool
    strings_cache_size: int
    busy_tool: str
    busy_sec: float
    queued_calls: int


class ServerWarmupStep(TypedDict, total=False):
    step: str
    ok: bool
    ms: float
    error: str


class ServerWarmupResult(TypedDict):
    ok: bool
    steps: list[ServerWarmupStep]
    health: ServerHealthResult


class LookupFuncResult(TypedDict):
    query: str
    fn: Function | None
    error: str | None


class IntConvertResult(TypedDict):
    input: str
    result: ConvertedNumber | None
    error: str | None


class FunctionQueryRow(Function, total=False):
    has_type: bool
    size_int: int


class FunctionQueryPage(TypedDict, total=False):
    data: list[FunctionQueryRow]
    next_offset: int | None
    error: str | None


class EntityQueryPage(TypedDict, total=False):
    kind: str
    data: list[dict[str, Any]]
    next_offset: int | None
    total: int
    error: str | None


class ImportsQueryPage(TypedDict):
    data: list[Import]
    next_offset: int | None


class IdbSaveResult(TypedDict):
    ok: bool
    path: str | None
    error: NotRequired[str]


class FindRegexResult(TypedDict, total=False):
    n: int
    matches: list[dict[str, Any]]
    cursor: dict[str, Any]
    error: str | None


class SearchTextLine(TypedDict, total=False):
    kind: str  # "disasm" | "comment"
    text: str


class SearchTextHit(TypedDict, total=False):
    addr: str
    function: str
    segment: str
    matches: list[SearchTextLine]


class SearchTextResult(TypedDict, total=False):
    n: int
    hits: list[SearchTextHit]
    cursor: dict[str, Any]
    error: str


# Cached strings list: [(ea, text), ...]
_strings_cache: list[tuple[int, str]] | None = None
_server_started_at = time.time()


def _get_strings_cache() -> list[tuple[int, str]]:
    """Get cached strings, building cache on first access.

    Both ASCII (C-style) and UTF-16 (wide) strings are scanned so that
    ``find_regex`` can locate wide-char strings, which are common in Unreal
    Engine and Windows binaries. ``idautils.Strings()`` defaults to
    ``strtypes=[0]`` (C strings only), missing UTF-16 content — see #263.
    """
    global _strings_cache
    if _strings_cache is None:
        strings = idautils.Strings()
        # strtype 0 = C (ASCII/UTF-8), strtype 1 = Unicode C-Style (UTF-16).
        strings.setup(strtypes=[0, 1])
        _strings_cache = [(s.ea, str(s)) for s in strings if s is not None]
    return _strings_cache


def invalidate_strings_cache():
    """Clear the strings cache (call after IDB changes)."""
    global _strings_cache
    _strings_cache = None
    invalidate_file_hash_cache()
    http_mod = sys.modules.get(f"{__package__}.http")
    if http_mod is not None and hasattr(http_mod, "invalidate_cors_policy_cache"):
        http_mod.invalidate_cors_policy_cache()


def init_caches():
    """Build caches on plugin startup (called from Ctrl+M)."""
    t0 = time.perf_counter()
    strings = _get_strings_cache()
    t1 = time.perf_counter()
    logger.info("[MCP] Cached %d strings in %.0fms", len(strings), (t1 - t0) * 1000)
    http_mod = sys.modules.get(f"{__package__}.http")
    if http_mod is not None and hasattr(http_mod, "refresh_cors_policy_on_main_thread"):
        http_mod.refresh_cors_policy_on_main_thread()


# ============================================================================
# Core API Functions
# ============================================================================


def _parse_func_query(query: str) -> int:
    """Fast path for common function query patterns. Returns ea or BADADDR."""
    q = query.strip()

    # 0x<hex> - direct address
    if q.startswith("0x") or q.startswith("0X"):
        try:
            return int(q, 16)
        except ValueError:
            pass

    # sub_<hex> - IDA auto-named function
    if q.startswith("sub_"):
        try:
            return int(q[4:], 16)
        except ValueError:
            pass

    return idaapi.BADADDR


def _coerce_sort_number(value, default: int = 0) -> int:
    """Parse decimal or prefixed string numbers used by generic entity rows."""
    if value in (None, ""):
        return default
    if isinstance(value, int):
        return value
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return default


def _get_indexed_func_apis():
    """Return (get_func_qty, getn_func) when both indexed IDA function APIs exist."""
    get_qty = getattr(ida_funcs, "get_func_qty", None)
    getn = getattr(ida_funcs, "getn_func", None)
    if callable(get_qty) and callable(getn):
        return get_qty, getn
    return None, None


def _get_indexed_name_apis():
    """Return (get_nlist_size, get_nlist_ea, get_nlist_name) when indexed nlist APIs exist."""
    get_size = getattr(ida_name, "get_nlist_size", None)
    get_ea = getattr(ida_name, "get_nlist_ea", None)
    get_nm = getattr(ida_name, "get_nlist_name", None)
    if callable(get_size) and callable(get_ea) and callable(get_nm):
        return get_size, get_ea, get_nm
    return None, None, None


def _iter_func_tuples(*, descending: bool = False):
    """Yield (start_ea, size_int) tuples, preferring indexed getn_func when available."""
    get_qty, getn = _get_indexed_func_apis()
    if get_qty is not None and getn is not None:
        qty = int(get_qty())
        indices = range(qty - 1, -1, -1) if descending else range(qty)
        for idx in indices:
            fn = getn(idx)
            if fn is None:
                continue
            yield (fn.start_ea, fn.end_ea - fn.start_ea)
        return

    for addr in idautils.Functions():
        fn = idaapi.get_func(addr)
        if not fn:
            continue
        yield (fn.start_ea, fn.end_ea - fn.start_ea)


def _iter_import_tuples():
    """Yield (ea, symbol_name, module_name) tuples lazily per import module."""
    nimps = ida_nalt.get_import_module_qty()
    for i in range(nimps):
        module_name = ida_nalt.get_import_module_name(i) or "<unnamed>"
        mod_items: list[tuple[int, str, str]] = []

        def imp_cb(ea, symbol_name, ordinal, _mod=module_name, _out=mod_items):
            if not symbol_name:
                symbol_name = f"#{ordinal}"
            _out.append((ea, symbol_name, _mod))
            return True

        ida_nalt.enum_import_names(i, imp_cb)
        for item in mod_items:
            yield item


def _collect_imports() -> list[Import]:
    """Collect all imports in the current database."""
    all_imports: list[Import] = []
    nimps = ida_nalt.get_import_module_qty()

    for i in range(nimps):
        module_name = ida_nalt.get_import_module_name(i) or "<unnamed>"

        def imp_cb(ea, symbol_name, ordinal, _mod=module_name):
            if not symbol_name:
                symbol_name = f"#{ordinal}"
            all_imports.append(
                Import(addr=hex(ea), imported_name=symbol_name, module=_mod)
            )
            return True

        ida_nalt.enum_import_names(i, imp_cb)

    return all_imports


def _paginate_imports(
    offset: int,
    count: int,
    *,
    name_filter: str = "",
    module_filter: str = "",
) -> Page[Import]:
    """Stream imports and stop enumerating once offset + eff_count + 1 matches are seen."""
    offset, eff_count = resolve_page_bounds(offset, count)
    end_idx = offset + eff_count
    name_matcher = compile_pattern_matcher(name_filter) if name_filter else None
    module_matcher = compile_pattern_matcher(module_filter) if module_filter else None

    page_data: list[Import] = []
    matched = 0
    has_more = False

    nimps = ida_nalt.get_import_module_qty()
    for i in range(nimps):
        if has_more:
            break
        module_name = ida_nalt.get_import_module_name(i) or "<unnamed>"
        if module_matcher is not None and not module_matcher(module_name):
            continue

        def imp_cb(ea, symbol_name, ordinal, _mod=module_name):
            nonlocal matched, has_more
            if not symbol_name:
                symbol_name = f"#{ordinal}"
            if name_matcher is not None and not name_matcher(symbol_name):
                return True
            if matched < offset:
                matched += 1
                return True
            if matched < end_idx:
                page_data.append(
                    Import(addr=hex(ea), imported_name=symbol_name, module=_mod)
                )
                matched += 1
                return True
            has_more = True
            return False

        ida_nalt.enum_import_names(i, imp_cb)

    return {
        "data": page_data,
        "next_offset": end_idx if has_more else None,
    }


def _segment_name_for_ea(ea: int) -> str | None:
    seg = idaapi.getseg(ea)
    if not seg:
        return None
    try:
        return idaapi.get_segm_name(seg)
    except Exception:
        return None


def _primary_text_key(kind: str) -> str:
    if kind == "strings":
        return "text"
    return "name"


def _collect_entities(kind: str, *, enrich: bool = True) -> list[dict]:
    if kind == "functions":
        rows: list[dict] = []
        for ea in idautils.Functions():
            fn = idaapi.get_func(ea)
            if not fn:
                continue
            size_int = fn.end_ea - fn.start_ea
            row: dict[str, Any] = {
                "kind": "function",
                "_ea": fn.start_ea,
                "addr": hex(fn.start_ea),
                "name": ida_funcs.get_func_name(fn.start_ea) or "<unnamed>",
                "size": hex(size_int),
                "size_int": size_int,
            }
            if enrich:
                row["segment"] = _segment_name_for_ea(fn.start_ea)
                row["has_type"] = bool(
                    ida_nalt.get_tinfo(ida_typeinf.tinfo_t(), fn.start_ea)
                )
            rows.append(row)
        return rows

    if kind == "globals":
        rows = []
        for ea, name in idautils.Names():
            if idaapi.get_func(ea) or name is None:
                continue
            row = {
                "kind": "global",
                "_ea": ea,
                "addr": hex(ea),
                "name": name,
            }
            if enrich:
                row["size"] = idc.get_item_size(ea)
                row["segment"] = _segment_name_for_ea(ea)
            rows.append(row)
        return rows

    if kind == "imports":
        rows = []
        for imp in _collect_imports():
            rows.append(
                {
                    "kind": "import",
                    "_ea": int(imp["addr"], 16),
                    "addr": imp["addr"],
                    "name": imp["imported_name"],
                    "module": imp["module"],
                }
            )
        return rows

    if kind == "strings":
        rows = []
        for ea, text in _get_strings_cache():
            row = {
                "kind": "string",
                "_ea": ea,
                "addr": hex(ea),
                "text": text,
                "length": len(text),
            }
            if enrich:
                row["segment"] = _segment_name_for_ea(ea)
            rows.append(row)
        return rows

    if kind == "names":
        rows = []
        imports_by_ea = (
            {int(imp["addr"], 16) for imp in _collect_imports()} if enrich else None
        )
        for ea, name in idautils.Names():
            row = {
                "kind": "name",
                "_ea": ea,
                "addr": hex(ea),
                "name": name,
            }
            if enrich:
                row["segment"] = _segment_name_for_ea(ea)
                row["is_function"] = bool(idaapi.get_func(ea))
                row["is_import"] = ea in imports_by_ea  # type: ignore[operator]
            rows.append(row)
        return rows

    return []


def _apply_projection(items: list[dict], fields: list[str] | None) -> list[dict]:
    if not fields:
        return items
    normalized = [str(f).strip() for f in fields if str(f).strip()]
    if not normalized:
        return items
    keep = set(normalized)
    keep.add("kind")
    projected = []
    for item in items:
        projected.append({k: v for k, v in item.items() if k in keep})
    return projected


def _build_health_payload() -> dict:
    auto_is_ok = getattr(ida_auto, "auto_is_ok", None)
    auto_analysis_ready = bool(auto_is_ok()) if callable(auto_is_ok) else None

    hexrays_ready = False
    try:
        hexrays_ready = bool(ida_hexrays.init_hexrays_plugin())
    except Exception:
        hexrays_ready = False

    idb_path = None
    try:
        idb_path = idc.get_idb_path()
    except Exception:
        idb_path = None

    return {
        "status": "ok",
        "uptime_sec": round(time.time() - _server_started_at, 3),
        "idb_path": idb_path,
        "module": ida_nalt.get_root_filename(),
        "input_path": ida_nalt.get_input_file_path(),
        "imagebase": hex(idaapi.get_imagebase()),
        "auto_analysis_ready": auto_analysis_ready,
        "hexrays_ready": hexrays_ready,
        "strings_cache_ready": _strings_cache is not None,
        "strings_cache_size": len(_strings_cache) if _strings_cache is not None else 0,
    }


@idasync
def _server_health_full() -> ServerHealthResult:
    return _build_health_payload()


@tool
def server_health() -> ServerHealthResult:
    """Health/ready probe for MCP server and current IDB state."""
    # Every field below needs the IDA main thread. Report the busy state
    # rather than queueing behind the very call we are meant to observe.
    busy = get_pump().busy_status()
    if busy is not None:
        return {
            "status": "busy",
            "uptime_sec": round(time.time() - _server_started_at, 3),
            "busy_tool": busy["tool"],
            "busy_sec": busy["elapsed_sec"],
            "queued_calls": busy["queued"],
        }
    return _server_health_full()


@idasync
def server_warmup(
    wait_auto_analysis: bool = True,
    build_caches: bool = True,
    init_hexrays: bool = True,
) -> ServerWarmupResult:
    """Warm up IDA subsystems. Called by idb_open; no longer exposed as an MCP tool."""
    steps = []

    if wait_auto_analysis:
        t0 = time.perf_counter()
        ida_auto.auto_wait()
        steps.append(
            {
                "step": "auto_wait",
                "ok": True,
                "ms": round((time.perf_counter() - t0) * 1000, 2),
            }
        )

    if build_caches:
        t0 = time.perf_counter()
        init_caches()
        steps.append(
            {
                "step": "init_caches",
                "ok": True,
                "ms": round((time.perf_counter() - t0) * 1000, 2),
            }
        )

    if init_hexrays:
        t0 = time.perf_counter()
        ok = bool(ida_hexrays.init_hexrays_plugin())
        step = {
            "step": "init_hexrays",
            "ok": ok,
            "ms": round((time.perf_counter() - t0) * 1000, 2),
        }
        if not ok:
            step["error"] = "Hex-Rays unavailable"
        steps.append(step)

    return {
        "ok": all(bool(step.get("ok")) for step in steps),
        "steps": steps,
        "health": _build_health_payload(),
    }


@tool
@idasync
def lookup_funcs(
    queries: Annotated[list[str] | str, "Address(es) or name(s)"],
) -> list[LookupFuncResult]:
    """Get functions by address or name (auto-detects)"""
    queries = normalize_list_input(queries)

    # Treat empty/"*" as "all functions" - but add limit
    if not queries or (len(queries) == 1 and queries[0] in ("*", "")):
        all_funcs = []
        for addr in idautils.Functions():
            all_funcs.append(get_function(addr))
            if len(all_funcs) >= 1000:
                break
        return [{"query": "*", "fn": fn, "error": None} for fn in all_funcs]

    results = []
    for query in queries:
        try:
            # Fast path: 0x<ea> or sub_<ea>
            ea = _parse_func_query(query)

            # Slow path: name lookup
            if ea == idaapi.BADADDR:
                ea = idaapi.get_name_ea(idaapi.BADADDR, query)

            if ea != idaapi.BADADDR:
                func = get_function(ea, raise_error=False)
                if func:
                    results.append({"query": query, "fn": func, "error": None})
                else:
                    results.append(
                        {"query": query, "fn": None, "error": "Not a function"}
                    )
            else:
                results.append({"query": query, "fn": None, "error": "Not found"})
        except Exception as e:
            results.append({"query": query, "fn": None, "error": str(e)})

    return results


_DEFAULT_MAX_INT_CONVERT_BYTES = 1024
_DEFAULT_MAX_INT_CONVERT_ITEMS = 256


def _get_int_convert_limit(env_name: str, default: int) -> int:
    raw = os.environ.get(env_name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
        return val if val > 0 else default
    except ValueError:
        return default


@tool
def int_convert(
    inputs: Annotated[
        list[NumberConversion] | NumberConversion,
        "Convert numbers to various formats (hex, decimal, binary, ascii)",
    ],
) -> list[IntConvertResult]:
    """Convert numbers to different formats"""
    inputs = normalize_dict_list(inputs, lambda s: {"text": s, "size": 64})
    max_bytes = _get_int_convert_limit(
        "IDA_MCP_MAX_INT_CONVERT_BYTES", _DEFAULT_MAX_INT_CONVERT_BYTES
    )
    max_items = _get_int_convert_limit(
        "IDA_MCP_MAX_INT_CONVERT_ITEMS", _DEFAULT_MAX_INT_CONVERT_ITEMS
    )
    max_text_len = 2 * max_bytes + 16

    if len(inputs) > max_items:
        return [
            {
                "input": "",
                "result": None,
                "error": f"Too many inputs: {len(inputs)} exceeds maximum of {max_items}",
            }
        ]

    results = []
    for item in inputs:
        raw_text = item.get("text", "")
        text = raw_text if isinstance(raw_text, str) else str(raw_text)
        size = item.get("size")

        if len(text.strip()) > max_text_len:
            results.append(
                {
                    "input": text[:64] + ("..." if len(text) > 64 else ""),
                    "result": None,
                    "error": f"Input length exceeds maximum of {max_text_len} characters",
                }
            )
            continue

        if size is not None:
            if isinstance(size, bool) or not isinstance(size, int):
                results.append(
                    {
                        "input": text,
                        "result": None,
                        "error": f"Invalid size: {size!r} (must be a non-negative integer)",
                    }
                )
                continue
            if size < 0 or size > max_bytes:
                results.append(
                    {
                        "input": text,
                        "result": None,
                        "error": f"Size {size} out of bounds (must be between 0 and {max_bytes} bytes)",
                    }
                )
                continue

        try:
            value = int(text, 0)
        except ValueError:
            results.append(
                {"input": text, "result": None, "error": f"Invalid number: {text}"}
            )
            continue

        if not size:
            # O(1) signed two's-complement byte width; value == 0 needs at least 1 byte.
            size = max(1, ((value + (value < 0)).bit_length() + 8) // 8)
            if size > max_bytes:
                results.append(
                    {
                        "input": text,
                        "result": None,
                        "error": f"Auto-computed size {size} exceeds maximum of {max_bytes} bytes",
                    }
                )
                continue

        try:
            bytes_data = value.to_bytes(size, "little", signed=True)
        except OverflowError:
            results.append(
                {
                    "input": text,
                    "result": None,
                    "error": f"Number {text} is too big for {size} bytes",
                }
            )
            continue

        ascii_str = ""
        for byte in bytes_data.rstrip(b"\x00"):
            if byte >= 32 and byte <= 126:
                ascii_str += chr(byte)
            else:
                ascii_str = None
                break

        results.append(
            {
                "input": text,
                "result": ConvertedNumber(
                    decimal=str(value),
                    hexadecimal=hex(value),
                    bytes=bytes_data.hex(" "),
                    ascii=ascii_str,
                    binary=bin(value),
                ),
                "error": None,
            }
        )

    return results


@tool
@idasync
def list_funcs(
    queries: Annotated[
        list[ListQuery] | ListQuery,
        "List functions with optional filtering and pagination",
    ],
) -> list[Page[Function]]:
    """List functions with optional filtering and offset/count pagination."""
    queries = normalize_dict_list(queries)

    # Single-query streaming fast path: stop once offset + eff_count + 1 matches are seen.
    if len(queries) == 1:
        query = queries[0]
        offset, eff_count = resolve_page_bounds(
            query.get("offset", 0), query.get("count", 100)
        )
        end_idx = offset + eff_count
        filter_pattern = query.get("filter") or ""
        page_data: list[Function] = []
        matched = 0
        has_more = False

        if filter_pattern in ("", "*"):
            for addr in idautils.Functions():
                if matched < offset:
                    matched += 1
                    continue
                if matched < end_idx:
                    page_data.append(get_function(addr))
                    matched += 1
                    continue
                has_more = True
                break
        else:
            try:
                matcher = compile_pattern_matcher(filter_pattern)
            except (re.error, ValueError):
                return [{"data": [], "next_offset": None}]
            for addr in idautils.Functions():
                fn = get_function(addr)
                if not matcher(str(fn.get("name") or "")):
                    continue
                if matched < offset:
                    matched += 1
                    continue
                if matched < end_idx:
                    page_data.append(fn)
                    matched += 1
                    continue
                has_more = True
                break

        return [
            {
                "data": page_data,
                "next_offset": end_idx if has_more else None,
            }
        ]

    remaining_unfiltered = sum(
        1 for q in queries if q.get("filter", "") in ("", "*")
    )
    remaining_filtered = len(queries) - remaining_unfiltered
    use_shared_all = len(queries) > 1 and remaining_filtered > 0
    reuse_unfiltered = len(queries) > 1 and not use_shared_all
    func_eas: list[int] | None = None
    func_cache: dict[int, Function] | None = {} if reuse_unfiltered else None
    all_functions: list[Function] | None = None

    def get_func_entry(addr: int) -> Function:
        if func_cache is not None:
            fn = func_cache.get(addr)
            if fn is None:
                fn = get_function(addr)
                func_cache[addr] = fn
            return fn
        return get_function(addr)

    results = []
    last_idx = len(queries) - 1
    for idx, query in enumerate(queries):
        offset = query.get("offset", 0)
        count = query.get("count", 100)
        filter_pattern = query.get("filter", "")

        if use_shared_all:
            if all_functions is None:
                all_functions = [get_function(addr) for addr in idautils.Functions()]
            rows_source = (
                all_functions
                if filter_pattern in ("", "*")
                else pattern_filter(all_functions, filter_pattern, "name")
            )
            results.append(paginate(rows_source, offset, count))
            if idx == last_idx:
                all_functions = None
            continue

        # Treat empty/"*" filter as "all"
        if filter_pattern in ("", "*"):
            remaining_unfiltered -= 1
            eas = func_eas if func_eas is not None else list(idautils.Functions())
            func_eas = eas if reuse_unfiltered and remaining_unfiltered > 0 else None
            page_eas = paginate(eas, offset, count)
            results.append(
                {
                    "data": [get_func_entry(addr) for addr in page_eas["data"]],
                    "next_offset": page_eas["next_offset"],
                }
            )
            if remaining_unfiltered == 0 and func_cache is not None:
                func_cache.clear()
            continue

        # Filtered query fallback
        filtered = pattern_filter(
            [get_function(addr) for addr in idautils.Functions()],
            filter_pattern,
            "name",
        )
        results.append(paginate(filtered, offset, count))

    return results


@tool
@idasync
def func_query(
    queries: Annotated[
        list[FunctionQuery] | FunctionQuery,
        "Richer function query (size/type/name filters + pagination)",
    ],
) -> list[FunctionQueryPage]:
    """Query functions with richer filtering than list_funcs."""
    queries = normalize_dict_list(queries)

    raw_funcs: list[tuple[int, int]] | None = None
    name_cache: dict[int, str] = {}
    tinfo_cache: dict[int, bool] = {}

    def get_raw_funcs() -> list[tuple[int, int]]:
        nonlocal raw_funcs
        if raw_funcs is None:
            raw_funcs = list(_iter_func_tuples())
        return raw_funcs

    def get_name(ea: int) -> str:
        name = name_cache.get(ea)
        if name is None:
            name = ida_funcs.get_func_name(ea) or "<unnamed>"
            name_cache[ea] = name
        return name

    def get_has_type(ea: int) -> bool:
        has_type = tinfo_cache.get(ea)
        if has_type is None:
            has_type = bool(ida_nalt.get_tinfo(ida_typeinf.tinfo_t(), ea))
            tinfo_cache[ea] = has_type
        return has_type

    # Single-query streaming / bounded top-K fast path.
    if len(queries) == 1:
        query = queries[0]
        offset_raw = query.get("offset", 0)
        count_raw = query.get("count", 50)
        eff_offset, eff_count = resolve_page_bounds(offset_raw, count_raw)
        end_idx = eff_offset + eff_count
        k = end_idx + 1

        sort_by = query.get("sort_by", "addr")
        descending = bool(query.get("descending", False))
        if sort_by not in ("addr", "name", "size"):
            sort_by = "addr"

        name_regex = query.get("name_regex", "")
        compiled_regex = None
        if name_regex:
            try:
                compiled_regex = compile_safe_regex(name_regex)
            except (re.error, ValueError):
                return [paginate([], offset_raw, count_raw)]

        name_filter = query.get("filter", "")
        name_matcher = None
        if name_filter:
            try:
                name_matcher = compile_pattern_matcher(name_filter)
            except (re.error, ValueError):
                return [paginate([], offset_raw, count_raw)]

        min_size = query.get("min_size")
        min_size_int = int(min_size) if min_size is not None else None
        max_size = query.get("max_size")
        max_size_int = int(max_size) if max_size is not None else None
        check_has_type = "has_type" in query
        require_type = bool(query.get("has_type")) if check_has_type else False

        is_unfiltered = (
            min_size_int is None
            and max_size_int is None
            and name_matcher is None
            and compiled_regex is None
            and not check_has_type
        )
        deadline = get_tool_deadline() if compiled_regex is not None else None

        def _matches_func(ea: int, sz: int) -> bool:
            if min_size_int is not None and sz < min_size_int:
                return False
            if max_size_int is not None and sz > max_size_int:
                return False
            if name_matcher is not None and not name_matcher(get_name(ea)):
                return False
            if compiled_regex is not None and not compiled_regex.search(get_name(ea)):
                return False
            if check_has_type and get_has_type(ea) is not require_type:
                return False
            return True

        get_qty, getn = _get_indexed_func_apis()
        page_raw: list[tuple[int, int]] = []
        has_more = False

        if sort_by == "addr" and get_qty is not None and getn is not None:
            qty = int(get_qty())
            if is_unfiltered:
                if descending:
                    start_i = qty - 1 - eff_offset
                    stop_i = max(-1, qty - 1 - end_idx)
                    if start_i >= 0:
                        for idx in range(start_i, stop_i, -1):
                            fn = getn(idx)
                            if fn is not None:
                                page_raw.append((fn.start_ea, fn.end_ea - fn.start_ea))
                    has_more = end_idx < qty
                else:
                    for idx in range(eff_offset, min(end_idx, qty)):
                        fn = getn(idx)
                        if fn is not None:
                            page_raw.append((fn.start_ea, fn.end_ea - fn.start_ea))
                    has_more = end_idx < qty
            else:
                indices = range(qty - 1, -1, -1) if descending else range(qty)
                matched = 0
                for scan_i, idx in enumerate(indices):
                    if (
                        deadline is not None
                        and (scan_i & 0x3FF) == 0
                        and time.monotonic() >= deadline
                    ):
                        break
                    fn = getn(idx)
                    if fn is None:
                        continue
                    ea = fn.start_ea
                    sz = fn.end_ea - ea
                    if not _matches_func(ea, sz):
                        continue
                    if matched < eff_offset:
                        matched += 1
                        continue
                    if matched < end_idx:
                        page_raw.append((ea, sz))
                        matched += 1
                        continue
                    has_more = True
                    break
        else:
            def _matching_stream():
                for scan_i, (ea, sz) in enumerate(_iter_func_tuples()):
                    if (
                        deadline is not None
                        and (scan_i & 0x3FF) == 0
                        and time.monotonic() >= deadline
                    ):
                        break
                    if is_unfiltered or _matches_func(ea, sz):
                        yield (ea, sz)

            if sort_by == "name":
                key_fn = lambda item: get_name(item[0]).lower()
            elif sort_by == "size":
                key_fn = lambda item: item[1]
            else:
                key_fn = lambda item: item[0]

            top = (
                heapq.nlargest(k, _matching_stream(), key=key_fn)
                if descending
                else heapq.nsmallest(k, _matching_stream(), key=key_fn)
            )
            has_more = len(top) > end_idx
            page_raw = top[eff_offset:end_idx]

        return [
            {
                "data": [
                    {
                        "addr": hex(ea),
                        "name": get_name(ea),
                        "size": hex(sz),
                        "has_type": get_has_type(ea),
                    }
                    for ea, sz in page_raw
                ],
                "next_offset": end_idx if has_more else None,
            }
        ]

    results = []
    for query in queries:
        offset = query.get("offset", 0)
        count = query.get("count", 50)
        eff_offset, eff_count = resolve_page_bounds(offset, count)
        end_idx = eff_offset + eff_count
        k = end_idx + 1
        sort_by = query.get("sort_by", "addr")
        descending = bool(query.get("descending", False))
        if sort_by not in ("addr", "name", "size"):
            sort_by = "addr"

        name_regex = query.get("name_regex", "")
        compiled_regex = None
        if name_regex:
            try:
                compiled_regex = compile_safe_regex(name_regex)
            except (re.error, ValueError):
                results.append(paginate([], offset, count))
                continue

        candidates = get_raw_funcs()

        min_size = query.get("min_size")
        if min_size is not None:
            min_size_int = int(min_size)
            candidates = [(ea, sz) for ea, sz in candidates if sz >= min_size_int]

        max_size = query.get("max_size")
        if max_size is not None:
            max_size_int = int(max_size)
            candidates = [(ea, sz) for ea, sz in candidates if sz <= max_size_int]

        name_filter = query.get("filter", "")
        if name_filter:
            try:
                name_matcher = compile_pattern_matcher(name_filter)
            except (re.error, ValueError):
                results.append(paginate([], offset, count))
                continue
            candidates = [
                (ea, sz) for ea, sz in candidates if name_matcher(get_name(ea))
            ]

        if compiled_regex is not None:
            deadline = get_tool_deadline()
            matched_cands: list[tuple[int, int]] = []
            for idx, (ea, sz) in enumerate(candidates):
                if (
                    deadline is not None
                    and (idx & 0x3FF) == 0
                    and time.monotonic() >= deadline
                ):
                    break
                if compiled_regex.search(get_name(ea)):
                    matched_cands.append((ea, sz))
            candidates = matched_cands

        if "has_type" in query:
            require_type = bool(query.get("has_type"))
            candidates = [
                (ea, sz) for ea, sz in candidates if get_has_type(ea) is require_type
            ]

        if sort_by == "name":
            key_fn = lambda item: get_name(item[0]).lower()
        elif sort_by == "size":
            key_fn = lambda item: item[1]
        else:
            key_fn = lambda item: item[0]

        if k < len(candidates):
            top = (
                heapq.nlargest(k, candidates, key=key_fn)
                if descending
                else heapq.nsmallest(k, candidates, key=key_fn)
            )
            has_more = len(top) > end_idx
            page_slice = top[eff_offset:end_idx]
            page: FunctionQueryPage = {
                "data": [
                    {
                        "addr": hex(ea),
                        "name": get_name(ea),
                        "size": hex(sz),
                        "has_type": get_has_type(ea),
                    }
                    for ea, sz in page_slice
                ],
                "next_offset": end_idx if has_more else None,
            }
        else:
            sorted_cands = sorted(candidates, key=key_fn, reverse=descending)
            page = paginate(sorted_cands, offset, count)
            page["data"] = [
                {
                    "addr": hex(ea),
                    "name": get_name(ea),
                    "size": hex(sz),
                    "has_type": get_has_type(ea),
                }
                for ea, sz in page["data"]
            ]
        results.append(page)

    return results


@tool
@idasync
def list_globals(
    queries: Annotated[
        list[ListQuery] | ListQuery,
        "List global variables with optional filtering and pagination",
    ],
) -> list[Page[Global]]:
    """List globals with optional filtering and offset/count pagination."""
    queries = normalize_dict_list(queries)

    # Single-query streaming fast path: stop once offset + eff_count + 1 matches are seen.
    if len(queries) == 1:
        query = queries[0]
        offset, eff_count = resolve_page_bounds(
            query.get("offset", 0), query.get("count", 100)
        )
        end_idx = offset + eff_count
        filter_pattern = query.get("filter") or ""
        matcher = (
            None
            if filter_pattern in ("", "*")
            else compile_pattern_matcher(filter_pattern)
        )

        page_data: list[Global] = []
        matched = 0
        has_more = False
        for addr, name in idautils.Names():
            if name is None or idaapi.get_func(addr):
                continue
            if matcher is not None and not matcher(name):
                continue
            if matched < offset:
                matched += 1
                continue
            if matched < end_idx:
                page_data.append(Global(addr=hex(addr), name=name))
                matched += 1
                continue
            has_more = True
            break

        return [
            {
                "data": page_data,
                "next_offset": end_idx if has_more else None,
            }
        ]

    raw_globals: list[tuple[int, str]] | None = None
    all_globals: list[Global] | None = None

    def get_raw_globals() -> list[tuple[int, str]]:
        nonlocal raw_globals
        if raw_globals is None:
            raw_globals = [
                (addr, name)
                for addr, name in idautils.Names()
                if not idaapi.get_func(addr) and name is not None
            ]
        return raw_globals

    results = []
    for query in queries:
        offset = query.get("offset", 0)
        count = query.get("count", 100)
        filter_pattern = query.get("filter", "")

        # Treat empty/"*" filter as "all"
        if filter_pattern in ("", "*"):
            page_raw = paginate(get_raw_globals(), offset, count)
            results.append(
                {
                    "data": [
                        Global(addr=hex(addr), name=name)
                        for addr, name in page_raw["data"]
                    ],
                    "next_offset": page_raw["next_offset"],
                }
            )
            continue

        if all_globals is None:
            all_globals = [
                Global(addr=hex(addr), name=name) for addr, name in get_raw_globals()
            ]
        filtered = pattern_filter(all_globals, filter_pattern, "name")
        results.append(paginate(filtered, offset, count))

    return results


@tool
@idasync
def entity_query(
    queries: Annotated[
        list[EntityQuery] | EntityQuery,
        "Generic entity query with filtering, projection, and pagination",
    ],
) -> list[EntityQueryPage]:
    """Query IDB entities with typed filters, projection, and pagination."""
    queries = normalize_dict_list(queries)
    results: list[dict] = []
    entity_cache: dict[str, list[dict]] = {}
    imports_ea_set: set[int] | None = None
    kind_remaining: dict[str, int] = {}
    for q in queries:
        k = str(q.get("kind", "functions") or "functions").lower()
        if k in {"functions", "globals", "imports", "strings", "names"}:
            kind_remaining[k] = kind_remaining.get(k, 0) + 1

    def _get_imports_ea_set() -> set[int]:
        nonlocal imports_ea_set
        if imports_ea_set is None:
            imports_ea_set = {int(imp["addr"], 16) for imp in _collect_imports()}
        return imports_ea_set

    def _parse_fields(fields_raw: Any) -> tuple[list[str] | None, set[str] | None]:
        if fields_raw is None:
            return None, None
        if isinstance(fields_raw, str):
            parsed = normalize_list_input(fields_raw)
        elif isinstance(fields_raw, list):
            parsed = [str(f) for f in fields_raw]
        else:
            parsed = [str(fields_raw)]
        normalized = {str(f).strip() for f in parsed if str(f).strip()}
        return parsed, (normalized if normalized else None)

    def _empty_entity_page(kind_val: str, include_total_val: bool) -> EntityQueryPage:
        out_page: EntityQueryPage = {
            "kind": kind_val,
            "data": [],
            "next_offset": None,
            "error": None,
        }
        if include_total_val:
            out_page["total"] = 0
        return out_page

    # Single-query streaming & bounded top-K fast path.
    if len(queries) == 1:
        query = queries[0]
        kind = str(query.get("kind", "functions") or "functions").lower()
        if kind not in {"functions", "globals", "imports", "strings", "names"}:
            return [
                {
                    "kind": kind,
                    "data": [],
                    "next_offset": None,
                    "total": 0,
                    "error": f"Unsupported kind: {kind}",
                }
            ]

        include_total = bool(query.get("include_total", True))
        segment_filter = str(query.get("segment", "") or "")
        sort_by = str(query.get("sort_by", "addr") or "addr")
        descending = bool(query.get("descending", False))
        offset_raw = int(query.get("offset", 0) or 0)
        count_raw = int(query["count"]) if query.get("count") is not None else 100
        eff_offset, eff_count = resolve_page_bounds(offset_raw, count_raw)
        end_idx = eff_offset + eff_count
        k = end_idx + 1
        fields, keep_fields = _parse_fields(query.get("fields"))

        filter_pattern = str(query.get("filter", "") or "")
        filter_matcher = None
        if filter_pattern:
            try:
                filter_matcher = compile_pattern_matcher(filter_pattern)
            except (re.error, ValueError):
                return [_empty_entity_page(kind, include_total)]

        regex = str(query.get("regex", "") or "")
        compiled_regex = None
        if regex:
            try:
                compiled_regex = compile_safe_regex(regex)
            except (re.error, ValueError):
                return [_empty_entity_page(kind, include_total)]

        module_filter = str(query.get("module", "") or "")
        module_matcher = None
        if module_filter and kind == "imports":
            try:
                module_matcher = compile_pattern_matcher(module_filter)
            except (re.error, ValueError):
                return [_empty_entity_page(kind, include_total)]

        seg_matcher = None
        if segment_filter and kind in {"functions", "globals", "strings", "names"}:
            try:
                seg_matcher = compile_pattern_matcher(segment_filter)
            except (re.error, ValueError):
                return [_empty_entity_page(kind, include_total)]

        min_ea: int | None = None
        min_addr = query.get("min_addr")
        if min_addr not in (None, ""):
            try:
                min_ea = parse_address(min_addr)
            except Exception:
                return [_empty_entity_page(kind, include_total)]

        max_ea: int | None = None
        max_addr = query.get("max_addr")
        if max_addr not in (None, ""):
            try:
                max_ea = parse_address(max_addr)
            except Exception:
                return [_empty_entity_page(kind, include_total)]

        is_unfiltered = (
            filter_matcher is None
            and compiled_regex is None
            and module_matcher is None
            and seg_matcher is None
            and min_ea is None
            and max_ea is None
        )
        deadline = get_tool_deadline() if compiled_regex is not None else None

        # Pre-computed enrichment caches for items that needed an enriched value during filtering/sorting.
        seg_cache: dict[int, str | None] = {}
        type_cache: dict[int, bool] = {}
        size_cache: dict[int, int] = {}
        is_func_cache: dict[int, bool] = {}
        is_imp_cache: dict[int, bool] = {}
        func_name_cache: dict[int, str] = {}

        def _get_func_name(ea_val: int) -> str:
            nm = func_name_cache.get(ea_val)
            if nm is None:
                nm = ida_funcs.get_func_name(ea_val) or "<unnamed>"
                func_name_cache[ea_val] = nm
            return nm

        def _get_seg(ea_val: int) -> str | None:
            if ea_val not in seg_cache:
                seg_cache[ea_val] = _segment_name_for_ea(ea_val)
            return seg_cache[ea_val]

        def _get_type(ea_val: int) -> bool:
            if ea_val not in type_cache:
                type_cache[ea_val] = bool(
                    ida_nalt.get_tinfo(ida_typeinf.tinfo_t(), ea_val)
                )
            return type_cache[ea_val]

        def _get_global_size(ea_val: int) -> int:
            if ea_val not in size_cache:
                size_cache[ea_val] = idc.get_item_size(ea_val)
            return size_cache[ea_val]

        def _get_is_func(ea_val: int) -> bool:
            if ea_val not in is_func_cache:
                is_func_cache[ea_val] = bool(idaapi.get_func(ea_val))
            return is_func_cache[ea_val]

        def _get_is_imp(ea_val: int) -> bool:
            if ea_val not in is_imp_cache:
                is_imp_cache[ea_val] = ea_val in _get_imports_ea_set()
            return is_imp_cache[ea_val]

        def _matches_item(raw_item: tuple) -> bool:
            ea_val = raw_item[0]
            if min_ea is not None and ea_val < min_ea:
                return False
            if max_ea is not None and ea_val > max_ea:
                return False
            if module_matcher is not None and not module_matcher(raw_item[2]):
                return False
            if filter_matcher is not None or compiled_regex is not None:
                if kind == "functions":
                    primary_val = _get_func_name(ea_val)
                else:
                    primary_val = str(raw_item[1] or "")
                if filter_matcher is not None and not filter_matcher(primary_val):
                    return False
                if compiled_regex is not None and not compiled_regex.search(primary_val):
                    return False
            if seg_matcher is not None:
                seg_val = _get_seg(ea_val)
                if not seg_matcher("" if seg_val is None else str(seg_val)):
                    return False
            return True

        def _materialize_page(raw_items: list[tuple]) -> list[dict]:
            need_is_imp_page = (
                kind == "names"
                and bool(raw_items)
                and (keep_fields is None or "is_import" in keep_fields)
            )
            page_imp_set = _get_imports_ea_set() if need_is_imp_page else None
            out_rows: list[dict] = []
            for item in raw_items:
                ea_val = item[0]
                if kind == "functions":
                    sz = item[1]
                    out: dict[str, Any] = {
                        "kind": "function",
                        "addr": hex(ea_val),
                        "name": _get_func_name(ea_val),
                        "size": hex(sz),
                    }
                    if keep_fields is None or "segment" in keep_fields:
                        out["segment"] = _get_seg(ea_val)
                    if keep_fields is None or "has_type" in keep_fields:
                        out["has_type"] = _get_type(ea_val)
                elif kind == "globals":
                    out = {
                        "kind": "global",
                        "addr": hex(ea_val),
                        "name": item[1],
                    }
                    if keep_fields is None or "size" in keep_fields:
                        out["size"] = _get_global_size(ea_val)
                    if keep_fields is None or "segment" in keep_fields:
                        out["segment"] = _get_seg(ea_val)
                elif kind == "imports":
                    out = {
                        "kind": "import",
                        "addr": hex(ea_val),
                        "name": item[1],
                        "module": item[2],
                    }
                elif kind == "strings":
                    text = item[1]
                    out = {
                        "kind": "string",
                        "addr": hex(ea_val),
                        "text": text,
                        "length": len(text),
                    }
                    if keep_fields is None or "segment" in keep_fields:
                        out["segment"] = _get_seg(ea_val)
                else:  # names
                    out = {
                        "kind": "name",
                        "addr": hex(ea_val),
                        "name": item[1],
                    }
                    if keep_fields is None or "segment" in keep_fields:
                        out["segment"] = _get_seg(ea_val)
                    if keep_fields is None or "is_function" in keep_fields:
                        out["is_function"] = _get_is_func(ea_val)
                    if keep_fields is None or "is_import" in keep_fields:
                        out["is_import"] = (
                            is_imp_cache[ea_val]
                            if ea_val in is_imp_cache
                            else (ea_val in page_imp_set)  # type: ignore[operator]
                        )
                out_rows.append(out)
            return _apply_projection(out_rows, fields)

        get_qty, getn = _get_indexed_func_apis()
        get_nlist_size, get_nlist_ea, get_nlist_name = _get_indexed_name_apis()

        page_raw: list[tuple] = []
        has_more = False
        total_count = 0
        used_fast_path = False

        # Fast path A: O(count) unfiltered address-ordered queries with O(1) total.
        if sort_by == "addr" and is_unfiltered:
            if kind == "functions" and get_qty is not None and getn is not None:
                total_count = int(get_qty())
                if descending:
                    start_i = total_count - 1 - eff_offset
                    stop_i = max(-1, total_count - 1 - end_idx)
                    if start_i >= 0:
                        for idx in range(start_i, stop_i, -1):
                            fn = getn(idx)
                            if fn is not None:
                                page_raw.append((fn.start_ea, fn.end_ea - fn.start_ea))
                else:
                    for idx in range(eff_offset, min(end_idx, total_count)):
                        fn = getn(idx)
                        if fn is not None:
                            page_raw.append((fn.start_ea, fn.end_ea - fn.start_ea))
                has_more = end_idx < total_count
                used_fast_path = True
            elif kind == "strings":
                strings_cache = _get_strings_cache()
                total_count = len(strings_cache)
                if descending:
                    start_i = total_count - 1 - eff_offset
                    stop_i = max(-1, total_count - 1 - end_idx)
                    if start_i >= 0:
                        page_raw = [
                            strings_cache[idx] for idx in range(start_i, stop_i, -1)
                        ]
                else:
                    page_raw = list(strings_cache[eff_offset:end_idx])
                has_more = end_idx < total_count
                used_fast_path = True
            elif kind == "names" and get_nlist_size is not None:
                total_count = int(get_nlist_size())
                if descending:
                    start_i = total_count - 1 - eff_offset
                    stop_i = max(-1, total_count - 1 - end_idx)
                    if start_i >= 0:
                        for idx in range(start_i, stop_i, -1):
                            page_raw.append((get_nlist_ea(idx), get_nlist_name(idx)))
                else:
                    for idx in range(eff_offset, min(end_idx, total_count)):
                        page_raw.append((get_nlist_ea(idx), get_nlist_name(idx)))
                has_more = end_idx < total_count
                used_fast_path = True

        # Fast path B: Streaming filtered/ordered address queries (no dict allocation, early exit when include_total=False).
        if not used_fast_path and sort_by == "addr":
            ordered_stream = None
            if kind == "functions" and get_qty is not None and getn is not None:
                ordered_stream = _iter_func_tuples(descending=descending)
            elif kind == "names" and get_nlist_size is not None:
                def _iter_indexed_names(desc: bool = descending):
                    qty = int(get_nlist_size())
                    indices = range(qty - 1, -1, -1) if desc else range(qty)
                    for idx in indices:
                        yield (get_nlist_ea(idx), get_nlist_name(idx))
                ordered_stream = _iter_indexed_names()
            elif kind == "strings":
                def _iter_strings(desc: bool = descending):
                    sc = _get_strings_cache()
                    return reversed(sc) if desc else iter(sc)
                ordered_stream = _iter_strings()
            elif not include_total and not descending:
                if kind == "globals":
                    def _iter_globals():
                        for ea_val, nm in idautils.Names():
                            if nm is None or idaapi.get_func(ea_val):
                                continue
                            yield (ea_val, nm)
                    ordered_stream = _iter_globals()
                elif kind == "names":
                    ordered_stream = iter(idautils.Names())
                elif kind == "imports":
                    ordered_stream = _iter_import_tuples()

            if ordered_stream is not None:
                matched = 0
                for scan_i, item in enumerate(ordered_stream):
                    if (
                        deadline is not None
                        and (scan_i & 0x3FF) == 0
                        and time.monotonic() >= deadline
                    ):
                        break
                    if not is_unfiltered and not _matches_item(item):
                        continue
                    if matched < eff_offset:
                        matched += 1
                        continue
                    if matched < end_idx:
                        page_raw.append(item)
                        matched += 1
                        continue
                    has_more = True
                    matched += 1
                    if not include_total:
                        break
                total_count = matched
                used_fast_path = True

        # Path C: Bounded top-K heap selection over streaming lightweight tuples.
        if not used_fast_path:
            def _raw_entity_stream():
                if kind == "functions":
                    yield from _iter_func_tuples()
                elif kind == "globals":
                    for ea_val, nm in idautils.Names():
                        if nm is None or idaapi.get_func(ea_val):
                            continue
                        yield (ea_val, nm)
                elif kind == "imports":
                    yield from _iter_import_tuples()
                elif kind == "strings":
                    yield from _get_strings_cache()
                else:  # names
                    if get_nlist_size is not None:
                        qty = int(get_nlist_size())
                        for idx in range(qty):
                            yield (get_nlist_ea(idx), get_nlist_name(idx))
                    else:
                        yield from idautils.Names()

            total_matched = 0

            def _filtered_stream():
                nonlocal total_matched
                for scan_i, item in enumerate(_raw_entity_stream()):
                    if (
                        deadline is not None
                        and (scan_i & 0x3FF) == 0
                        and time.monotonic() >= deadline
                    ):
                        break
                    if not is_unfiltered and not _matches_item(item):
                        continue
                    total_matched += 1
                    yield item

            def _sort_key(item: tuple):
                ea_val = item[0]
                if sort_by == "addr":
                    return ea_val
                if sort_by == "size":
                    if kind == "functions":
                        return item[1]
                    if kind == "globals":
                        return _coerce_sort_number(_get_global_size(ea_val))
                    return 0
                if sort_by == "length":
                    if kind == "strings":
                        return len(item[1])
                    return 0
                if sort_by == "name":
                    if kind == "functions":
                        return _get_func_name(ea_val).lower()
                    if kind == "strings":
                        return ""
                    return str(item[1] or "").lower()
                if sort_by == "text":
                    return str(item[1] or "").lower() if kind == "strings" else ""
                if sort_by == "module":
                    return str(item[2] or "").lower() if kind == "imports" else ""
                if sort_by == "segment":
                    if kind in {"functions", "globals", "strings", "names"}:
                        seg_val = _get_seg(ea_val)
                        return str(seg_val).lower()
                    return ""
                if sort_by == "has_type":
                    return str(_get_type(ea_val)).lower() if kind == "functions" else ""
                if sort_by == "is_function":
                    return str(_get_is_func(ea_val)).lower() if kind == "names" else ""
                if sort_by == "is_import":
                    return str(_get_is_imp(ea_val)).lower() if kind == "names" else ""
                if sort_by == "kind":
                    return kind
                return ""

            top = (
                heapq.nlargest(k, _filtered_stream(), key=_sort_key)
                if descending
                else heapq.nsmallest(k, _filtered_stream(), key=_sort_key)
            )
            has_more = len(top) > end_idx
            page_raw = top[eff_offset:end_idx]
            total_count = total_matched

        data = _materialize_page(page_raw)
        res_entry: EntityQueryPage = {
            "kind": kind,
            "data": data,
            "next_offset": end_idx if has_more else None,
            "error": None,
        }
        if include_total:
            res_entry["total"] = total_count
        return [res_entry]

    for query in queries:
        kind = str(query.get("kind", "functions") or "functions").lower()
        if kind not in {"functions", "globals", "imports", "strings", "names"}:
            results.append(
                {
                    "kind": kind,
                    "data": [],
                    "next_offset": None,
                    "total": 0,
                    "error": f"Unsupported kind: {kind}",
                }
            )
            continue

        kind_remaining[kind] -= 1
        keep_cached = kind_remaining[kind] > 0

        segment_filter = str(query.get("segment", "") or "")
        sort_by = str(query.get("sort_by", "addr") or "addr")
        fields_raw = query.get("fields")
        fields = None
        if fields_raw is not None:
            if isinstance(fields_raw, str):
                fields = normalize_list_input(fields_raw)
            elif isinstance(fields_raw, list):
                fields = [str(f) for f in fields_raw]
            else:
                fields = [str(fields_raw)]

        if keep_cached:
            if kind not in entity_cache:
                entity_cache[kind] = _collect_entities(kind, enrich=False)
            rows = list(entity_cache[kind])
        else:
            cached_rows = entity_cache.pop(kind, None)
            rows = (
                cached_rows
                if cached_rows is not None
                else _collect_entities(kind, enrich=False)
            )

        def _row_ea(row: dict) -> int:
            ea = row.get("_ea")
            if ea is not None:
                return ea
            return int(str(row.get("addr", "0x0")), 16)

        primary_key = _primary_text_key(kind)
        filter_pattern = str(query.get("filter", "") or "")
        if filter_pattern:
            try:
                rows = pattern_filter(rows, filter_pattern, primary_key)
            except (re.error, ValueError):
                rows = []

        regex = str(query.get("regex", "") or "")
        if regex:
            try:
                compiled = compile_safe_regex(regex)
                deadline = get_tool_deadline()
                matched_rows: list[dict] = []
                for idx, row in enumerate(rows):
                    if deadline is not None and (idx & 0x3FF) == 0 and time.monotonic() >= deadline:
                        break
                    if compiled.search(str(row.get(primary_key, ""))):
                        matched_rows.append(row)
                rows = matched_rows
            except (re.error, ValueError):
                rows = []

        module_filter = str(query.get("module", "") or "")
        if module_filter and kind == "imports":
            rows = pattern_filter(rows, module_filter, "module")

        min_addr = query.get("min_addr")
        if min_addr not in (None, ""):
            try:
                min_ea = parse_address(min_addr)
                rows = [row for row in rows if _row_ea(row) >= min_ea]
            except Exception:
                rows = []

        max_addr = query.get("max_addr")
        if max_addr not in (None, ""):
            try:
                max_ea = parse_address(max_addr)
                rows = [row for row in rows if _row_ea(row) <= max_ea]
            except Exception:
                rows = []

        # Enrich deferred fields before filtering/sorting ONLY when needed by segment filter or sort_by.
        need_seg_early = (
            kind in {"functions", "globals", "strings", "names"}
            and (bool(segment_filter) or sort_by == "segment")
        )
        need_type_early = kind == "functions" and sort_by == "has_type"
        need_global_size_early = kind == "globals" and sort_by == "size"
        need_is_func_early = kind == "names" and sort_by == "is_function"
        need_is_imp_early = kind == "names" and sort_by == "is_import"

        if (
            need_seg_early
            or need_type_early
            or need_global_size_early
            or need_is_func_early
            or need_is_imp_early
        ):
            imp_set = _get_imports_ea_set() if (need_is_imp_early and rows) else None
            for row in rows:
                ea_val = _row_ea(row)
                if need_seg_early and "segment" not in row:
                    row["segment"] = _segment_name_for_ea(ea_val)
                if need_type_early and "has_type" not in row:
                    row["has_type"] = bool(
                        ida_nalt.get_tinfo(ida_typeinf.tinfo_t(), ea_val)
                    )
                if need_global_size_early and "size" not in row:
                    row["size"] = idc.get_item_size(ea_val)
                if need_is_func_early and "is_function" not in row:
                    row["is_function"] = bool(idaapi.get_func(ea_val))
                if need_is_imp_early and "is_import" not in row:
                    row["is_import"] = ea_val in imp_set  # type: ignore[operator]

        if segment_filter and kind in {"functions", "globals", "strings", "names"}:
            rows = pattern_filter(rows, segment_filter, "segment")

        offset = int(query.get("offset", 0) or 0)
        count = int(query["count"]) if query.get("count") is not None else 100
        eff_offset, eff_count = resolve_page_bounds(offset, count)
        end_idx = eff_offset + eff_count
        k = end_idx + 1
        descending = bool(query.get("descending", False))
        if sort_by == "addr":
            sort_key_fn = _row_ea
        elif sort_by in {"size", "length"}:
            sort_key_fn = lambda row: (
                row["size_int"]
                if "size_int" in row
                else _coerce_sort_number(row.get(sort_by, 0))
            )
        else:
            sort_key_fn = lambda row: str(row.get(sort_by, "")).lower()

        if k < len(rows):
            top_rows = (
                heapq.nlargest(k, rows, key=sort_key_fn)
                if descending
                else heapq.nsmallest(k, rows, key=sort_key_fn)
            )
            page = {
                "data": top_rows[eff_offset:end_idx],
                "next_offset": end_idx if len(top_rows) > end_idx else None,
            }
        else:
            rows.sort(key=sort_key_fn, reverse=descending)
            page = paginate(rows, offset, count)

        keep_fields: set[str] | None = None
        if fields is not None:
            normalized_fields = {str(f).strip() for f in fields if str(f).strip()}
            if normalized_fields:
                keep_fields = normalized_fields

        need_is_imp_page = (
            kind == "names"
            and bool(page["data"])
            and (keep_fields is None or "is_import" in keep_fields)
            and any("is_import" not in item for item in page["data"])
        )
        page_imp_set = _get_imports_ea_set() if need_is_imp_page else None

        data: list[dict] = []
        for item in page["data"]:
            ea_val = _row_ea(item)
            out = {k: v for k, v in item.items() if k not in ("size_int", "_ea")}
            if kind == "functions":
                if (keep_fields is None or "segment" in keep_fields) and "segment" not in out:
                    out["segment"] = _segment_name_for_ea(ea_val)
                if (keep_fields is None or "has_type" in keep_fields) and "has_type" not in out:
                    out["has_type"] = bool(
                        ida_nalt.get_tinfo(ida_typeinf.tinfo_t(), ea_val)
                    )
            elif kind == "globals":
                if (keep_fields is None or "size" in keep_fields) and "size" not in out:
                    out["size"] = idc.get_item_size(ea_val)
                if (keep_fields is None or "segment" in keep_fields) and "segment" not in out:
                    out["segment"] = _segment_name_for_ea(ea_val)
            elif kind == "strings":
                if (keep_fields is None or "segment" in keep_fields) and "segment" not in out:
                    out["segment"] = _segment_name_for_ea(ea_val)
            elif kind == "names":
                if (keep_fields is None or "segment" in keep_fields) and "segment" not in out:
                    out["segment"] = _segment_name_for_ea(ea_val)
                if (keep_fields is None or "is_function" in keep_fields) and "is_function" not in out:
                    out["is_function"] = bool(idaapi.get_func(ea_val))
                if (keep_fields is None or "is_import" in keep_fields) and "is_import" not in out:
                    out["is_import"] = ea_val in page_imp_set  # type: ignore[operator]
            data.append(out)

        data = _apply_projection(data, fields)

        results.append(
            {
                "kind": kind,
                "data": data,
                "next_offset": page["next_offset"],
                "total": len(rows),
                "error": None,
            }
        )

    return results


@tool
@idasync
def imports(
    offset: Annotated[int, "Starting pagination index (default: 0)"] = 0,
    count: Annotated[int, "Maximum rows (0 returns all imports)"] = 100,
) -> Page[Import]:
    """List imports with module names using offset/count pagination."""
    return _paginate_imports(offset, count)


@tool
@idasync
def imports_query(
    queries: Annotated[
        list[ImportQuery] | ImportQuery,
        "Import query with import/module filters and pagination",
    ],
) -> list[ImportsQueryPage]:
    """Query imports with richer filtering than imports(offset,count)."""
    queries = normalize_dict_list(queries)
    if len(queries) == 1:
        query = queries[0]
        return [
            _paginate_imports(
                query.get("offset", 0),
                query.get("count", 100),
                name_filter=query.get("filter", ""),
                module_filter=query.get("module", ""),
            )
        ]

    all_imports = _collect_imports()
    results = []

    for query in queries:
        filtered = all_imports
        name_filter = query.get("filter", "")
        module_filter = query.get("module", "")

        if name_filter:
            filtered = pattern_filter(filtered, name_filter, "imported_name")
        if module_filter:
            filtered = pattern_filter(filtered, module_filter, "module")

        results.append(
            paginate(filtered, query.get("offset", 0), query.get("count", 100))
        )

    return results


_ALLOWED_IDB_EXTENSIONS = frozenset({".i64", ".idb"})


def _validate_idb_save_path(raw_path: str, current_idb: str) -> tuple[str | None, str | None]:
    """Confine an explicit idb_save destination to a canonical .i64/.idb inside the active IDB dir."""
    if "\x00" in raw_path:
        return None, "Invalid destination path: null byte not allowed"

    if not current_idb:
        return None, "Could not resolve active IDB directory"

    idb_dir = os.path.realpath(os.path.dirname(os.path.abspath(current_idb)))
    candidate = raw_path if os.path.isabs(raw_path) else os.path.join(idb_dir, raw_path)

    # Reject symlinks directly on the target path before canonicalizing
    if os.path.islink(candidate):
        return None, "Destination path cannot be a symlink"

    # Resolve parent directory and final target path canonically
    parent_dir = os.path.dirname(os.path.abspath(candidate))
    basename = os.path.basename(os.path.abspath(candidate))
    if not basename or basename in (".", ".."):
        return None, "Destination path must name a file"

    resolved_parent = os.path.realpath(parent_dir)
    resolved_target = os.path.realpath(os.path.join(resolved_parent, basename))

    try:
        common = os.path.commonpath([resolved_target, idb_dir])
    except ValueError:
        return None, "Destination path escapes the active IDB directory"

    if os.path.normcase(common) != os.path.normcase(idb_dir):
        return None, "Destination path escapes the active IDB directory"

    if os.path.normcase(resolved_target) == os.path.normcase(idb_dir) or os.path.isdir(
        resolved_target
    ):
        return None, "Destination path cannot be a directory"

    _, ext = os.path.splitext(resolved_target)
    if ext.lower() not in _ALLOWED_IDB_EXTENSIONS:
        return None, "Destination path must have a .i64 or .idb extension"

    return resolved_target, None


@tool
@idasync
def idb_save(
    path: Annotated[str, "Optional destination path (default: current IDB path)"] = "",
) -> IdbSaveResult:
    """Save active IDB to disk, optionally to a provided path.

    The open database is backed by loose working files (.id0/.id1/.id2/.nam/.til)
    that IDA actively manages, headless included. Killing them out from under the
    open database corrupts it (issues #446, #498), so DBFL_KILL is never used
    here: an in-place save uses IDA's native save (Ctrl+W), and an explicit
    different destination gets a compressed copy while the working files stay.
    """
    from .rpc import ToolErrorResult

    try:
        raw_path = path.strip() if path else ""
        current = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
        if not raw_path:
            save_path = current
            if not save_path:
                return ToolErrorResult(
                    {"ok": False, "path": None, "error": "Could not resolve IDB path"}
                )
            ok = bool(ida_loader.save_database(None, 0))
        else:
            save_path, err = _validate_idb_save_path(raw_path, current)
            if err is not None or not save_path:
                return ToolErrorResult(
                    {"ok": False, "path": None, "error": err or "Invalid destination path"}
                )
            current_real = os.path.realpath(current) if current else ""
            if os.path.normcase(save_path) != os.path.normcase(current_real):
                ok = bool(ida_loader.save_database(save_path, ida_loader.DBFL_COMP))
            else:
                ok = bool(ida_loader.save_database(None, 0))

        result: dict = {"ok": ok, "path": save_path}
        if not ok:
            result["error"] = "save_database returned false"
            return ToolErrorResult(result)
        return result
    except Exception as e:
        return ToolErrorResult({"ok": False, "path": path or None, "error": str(e)})


@tool
@idasync
def find_regex(
    pattern: Annotated[str, "Regex pattern to search for in strings"],
    limit: Annotated[int, "Max matches (default: 30, max: 500)"] = 30,
    offset: Annotated[int, "Skip first N matches (default: 0)"] = 0,
) -> FindRegexResult:
    """Search strings by case-insensitive regex with offset/limit pagination."""
    if limit <= 0:
        limit = 30
    if limit > 500:
        limit = 500

    matches = []
    try:
        regex = compile_safe_regex(pattern, re.IGNORECASE)
    except (re.error, ValueError) as e:
        return ToolErrorResult({
            "n": 0,
            "matches": [],
            "cursor": {"done": True},
            "error": f"Invalid regex: {e}",
        })
    strings = _get_strings_cache()
    deadline = get_tool_deadline()

    skipped = 0
    more = False
    for idx, (ea, text) in enumerate(strings):
        if deadline is not None and (idx & 0x3FF) == 0 and time.monotonic() >= deadline:
            more = True
            break
        if regex.search(text):
            if skipped < offset:
                skipped += 1
                continue
            if len(matches) >= limit:
                more = True
                break
            matches.append({"addr": hex(ea), "string": text})

    return {
        "n": len(matches),
        "matches": matches,
        "cursor": {"next": offset + limit} if more else {"done": True},
    }


_COMMENT_SCOLORS = (
    ida_lines.SCOLOR_REGCMT,
    ida_lines.SCOLOR_RPTCMT,
    ida_lines.SCOLOR_AUTOCMT,
    ida_lines.SCOLOR_COLLAPSED,
)


def _line_is_comment(tagged: str) -> bool:
    """A rendered listing line is a comment if it carries any comment SCOLOR tag."""
    if not tagged:
        return False
    for sc in _COMMENT_SCOLORS:
        if ida_lines.COLOR_ON + sc in tagged:
            return True
    return False


def _classify_hit_lines(
    ea: int,
    matcher,
    want_disasm: bool,
    want_comments: bool,
    max_lines: int = 32,
) -> list[SearchTextLine]:
    """Render the listing for `ea` once, classify each line, return matching lines."""
    out: list[SearchTextLine] = []
    try:
        result = ida_lines.generate_disassembly(ea, max_lines, False, False)
    except Exception:
        return out
    # Bindings vary: (n, lineno, lines) or (lines, lineno).
    lines = None
    if isinstance(result, tuple):
        for item in result:
            if isinstance(item, (list, tuple)) and item and isinstance(item[0], str):
                lines = list(item)
                break
    if lines is None:
        return out

    for tagged in lines:
        text = ida_lines.tag_remove(tagged) or ""
        if not text or not matcher(text):
            continue
        is_cmt = _line_is_comment(tagged)
        kind = "comment" if is_cmt else "disasm"
        if kind == "disasm" and not want_disasm:
            continue
        if kind == "comment" and not want_comments:
            continue
        out.append({"kind": kind, "text": text})
    return out


def _exec_segments() -> list[tuple[int, int]]:
    """Return [(start, end)] for executable segments in address order."""
    ranges: list[tuple[int, int]] = []
    for seg_ea in idautils.Segments():
        seg = idaapi.getseg(seg_ea)
        if not seg:
            continue
        if not (seg.perm & idaapi.SEGPERM_EXEC):
            continue
        ranges.append((seg.start_ea, seg.end_ea))
    return ranges


def _all_segments() -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    for seg_ea in idautils.Segments():
        seg = idaapi.getseg(seg_ea)
        if seg:
            ranges.append((seg.start_ea, seg.end_ea))
    return ranges


@tool
@idasync
def search_text(
    pattern: Annotated[str, "Text to search for in the rendered listing (literal substring by default)"],
    limit: Annotated[int, "Max hits per page (default: 30, max: 500)"] = 30,
    start: Annotated[str, "Lower bound (hex or symbol). Empty = first segment."] = "",
    end: Annotated[str, "Upper bound (hex or symbol, exclusive). Empty = last segment."] = "",
    regex: Annotated[bool, "Treat pattern as a Python regex"] = False,
    case_sensitive: Annotated[bool, "Case-sensitive match (default: false)"] = False,
    include: Annotated[str, "'disasm' | 'comments' | 'all' (default: all)"] = "all",
    code_only: Annotated[bool, "Restrict search to executable segments (default: true)"] = True,
) -> SearchTextResult:
    """Search the rendered listing for `pattern` over [start, end).

    Iterates `idautils.Heads()` in pure Python and renders each via
    `ida_lines.generate_disassembly()`. Per-head iteration is cheap and
    yields between heads, so the per-tool deadline (sync_wrapper) and the
    UI Cancel button both interrupt the walk reliably — unlike the C-level
    `ida_search.find_text()` it replaced, which on huge .text segments
    could run for minutes without polling `user_cancelled()`.

    Use `start`/`end` to scope the work for predictable performance on
    large binaries; without them the scan covers the whole image.
    """
    if limit <= 0:
        limit = 30
    if limit > 500:
        limit = 500

    include = (include or "all").lower()
    if include not in ("disasm", "comments", "all"):
        return ToolErrorResult({"n": 0, "hits": [], "cursor": {"done": True}, "error": f"invalid include: {include!r}"})

    want_disasm = include in ("disasm", "all")
    want_comments = include in ("comments", "all")

    # Per-line matcher (Python re or substring; case folding done here).
    if regex:
        try:
            flags = 0 if case_sensitive else re.IGNORECASE
            rx = compile_safe_regex(pattern, flags)
        except (re.error, ValueError) as e:
            return ToolErrorResult({"n": 0, "hits": [], "cursor": {"done": True}, "error": f"invalid regex: {e}"})
        matcher = lambda s: bool(rx.search(s))
    elif case_sensitive:
        needle = pattern
        matcher = lambda s: needle in s
    else:
        needle = pattern.lower()
        matcher = lambda s: needle in s.lower()

    segments = _exec_segments() if code_only else _all_segments()
    if not segments:
        return {"n": 0, "hits": [], "cursor": {"done": True}}

    if start:
        try:
            start_ea = parse_address(start)
        except Exception as e:
            return ToolErrorResult({"n": 0, "hits": [], "cursor": {"done": True}, "error": f"invalid start: {e}"})
    else:
        start_ea = segments[0][0]

    if end:
        try:
            end_ea = parse_address(end)
        except Exception as e:
            return ToolErrorResult({"n": 0, "hits": [], "cursor": {"done": True}, "error": f"invalid end: {e}"})
    else:
        end_ea = segments[-1][1]

    if end_ea <= start_ea:
        return {"n": 0, "hits": [], "cursor": {"done": True}}

    hits: list[SearchTextHit] = []
    next_cursor: int | None = None
    cancelled = False
    # Chunk the address space into fixed-size windows and call Heads() per
    # chunk. This bounds each Heads()/next_head() C call to one CHUNK_BYTES
    # scan — without it, a single next_head over a huge undefined gap can
    # run for tens of seconds without yielding to Python, so neither the
    # tool deadline nor the cancel flag can interrupt it.
    #
    # Between chunks we check (a) our own monotonic deadline directly
    # (independent of sync.py's Timer, which can be starved by GIL contention
    # on big binaries), and (b) the global cancel flag for UI-driven cancels.
    # Either path returns a partial result with cursor.cancelled=True.
    CHUNK_BYTES = 65536
    deadline = get_tool_deadline()

    for seg_start, seg_end in segments:
        if cancelled or len(hits) >= limit:
            break
        if seg_end <= start_ea:
            continue
        if seg_start >= end_ea:
            break
        walk_start = max(seg_start, start_ea)
        walk_end = min(seg_end, end_ea)
        chunk_ea = walk_start
        while chunk_ea < walk_end:
            if cancelled or len(hits) >= limit:
                break
            if (deadline is not None and time.monotonic() >= deadline) \
                    or ida_kernwin.user_cancelled():
                cancelled = True
                next_cursor = chunk_ea
                break
            chunk_end = min(chunk_ea + CHUNK_BYTES, walk_end)
            for head_ea in idautils.Heads(chunk_ea, chunk_end):
                lines = _classify_hit_lines(head_ea, matcher, want_disasm, want_comments)
                if not lines:
                    continue
                entry: SearchTextHit = {"addr": hex(head_ea), "matches": lines}
                func = idaapi.get_func(head_ea)
                if func is not None:
                    fname = ida_funcs.get_func_name(func.start_ea)
                    if fname:
                        entry["function"] = fname
                seg = idaapi.getseg(head_ea)
                if seg is not None:
                    sname = ida_segment.get_segm_name(seg)
                    if sname:
                        entry["segment"] = sname
                hits.append(entry)
                if len(hits) >= limit:
                    size = max(1, idaapi.get_item_size(head_ea))
                    next_cursor = head_ea + size
                    break
            chunk_ea = chunk_end

    cursor: dict[str, Any]
    if cancelled:
        cursor = {"next": hex(next_cursor), "cancelled": True}
    elif next_cursor is not None:
        cursor = {"next": hex(next_cursor)}
    else:
        cursor = {"done": True}

    return {"n": len(hits), "hits": hits, "cursor": cursor}
