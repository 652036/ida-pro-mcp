"""Memory reading and writing operations for IDA Pro MCP.

This module provides batch operations for reading and writing memory at various
granularities (bytes, integers, strings) and patching binary data.
"""

import re

from typing import Annotated, NotRequired, TypedDict
import ida_bytes
import idaapi

from .rpc import tool
from .sync import IDAError, idasync
from .utils import (
    IntRead,
    IntWrite,
    MemoryPatch,
    MemoryRead,
    normalize_list_input,
    parse_address,
    read_bytes_bss_safe,
    read_int_bss_safe,
)


class BytesReadResult(TypedDict):
    addr: str | None
    data: str | None
    error: NotRequired[str]


class IntReadResult(TypedDict):
    addr: str
    ty: str
    value: int | None
    error: NotRequired[str]


class StringReadResult(TypedDict):
    addr: str
    value: str | None
    error: NotRequired[str]


class GlobalValueResult(TypedDict):
    query: str
    value: str | None
    error: NotRequired[str]


class PatchResult(TypedDict):
    addr: str | None
    size: int
    error: NotRequired[str]


class IntWriteResult(TypedDict):
    addr: str
    ty: str
    value: str | None
    error: NotRequired[str]


# ============================================================================
# Memory Reading Operations
# ============================================================================

_DEFAULT_MAX_READ_BYTES = 1024 * 1024  # 1 MiB
_DEFAULT_MAX_STRING_BYTES = 65536  # 64 KiB
_DEFAULT_MAX_BATCH_ITEMS = 256
_DEFAULT_MAX_GLOBAL_BYTES = 8192  # Leave room for hex formatting in the RPC response.


def _get_memory_limit(env_name: str, default: int) -> int:
    import os

    raw = os.environ.get(env_name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
        return val if val > 0 else default
    except ValueError:
        return default


def _get_batch_byte_limit(batch_env_name: str, per_item_limit: int) -> int:
    return _get_memory_limit(batch_env_name, per_item_limit)


def _validate_batch_item_limit(items: list, item_label: str) -> None:
    max_items = _get_memory_limit("IDA_MCP_MAX_BATCH_ITEMS", _DEFAULT_MAX_BATCH_ITEMS)
    if len(items) > max_items:
        raise IDAError(
            f"Requested {len(items)} {item_label} exceeds maximum {max_items} "
            "(configure via IDA_MCP_MAX_BATCH_ITEMS)"
        )


def _check_batch_byte_budget(
    size: int, total_bytes_read: int, max_batch_bytes: int, env_hint: str
) -> None:
    if total_bytes_read + size > max_batch_bytes:
        raise ValueError(
            f"Cumulative read of {total_bytes_read + size} bytes exceeds batch maximum "
            f"{max_batch_bytes} bytes (configure via {env_hint})"
        )


@tool
@idasync
def get_bytes(
    regions: Annotated[
        list[MemoryRead] | MemoryRead,
        "Memory read requests ({addr, size}) or list of requests",
    ],
) -> list[BytesReadResult]:
    """Read bytes from memory addresses"""
    if isinstance(regions, dict):
        regions = [regions]

    _validate_batch_item_limit(regions, "regions")
    max_read_bytes = _get_memory_limit("IDA_MCP_MAX_READ_BYTES", _DEFAULT_MAX_READ_BYTES)
    max_batch_bytes = _get_batch_byte_limit("IDA_MCP_MAX_BATCH_READ_BYTES", max_read_bytes)
    total_bytes_read = 0
    results = []
    for item in regions:
        addr = item.get("addr", "")
        size = item.get("size", 0)

        try:
            if isinstance(size, bool) or not isinstance(size, int) or size < 0:
                raise ValueError(f"Invalid size: {size} (must be non-negative)")
            if size > max_read_bytes:
                raise ValueError(
                    f"Requested size {size} exceeds maximum {max_read_bytes} bytes "
                    "(configure via IDA_MCP_MAX_READ_BYTES)"
                )
            _check_batch_byte_budget(
                size,
                total_bytes_read,
                max_batch_bytes,
                "IDA_MCP_MAX_BATCH_READ_BYTES or IDA_MCP_MAX_READ_BYTES",
            )
            ea = parse_address(addr)
            raw = read_bytes_bss_safe(ea, size)
            total_bytes_read += len(raw)
            data = " ".join(f"{x:#02x}" for x in raw)
            results.append({"addr": addr, "data": data})
        except Exception as e:
            results.append({"addr": addr, "data": None, "error": str(e)})

    return results


_INT_CLASS_RE = re.compile(r"^(?P<sign>[iu])(?P<bits>8|16|32|64)(?P<endian>le|be)?$")


def _parse_int_class(text: str) -> tuple[int, bool, str, str]:
    if not text:
        raise ValueError("Missing integer class")

    cleaned = text.strip().lower()
    match = _INT_CLASS_RE.match(cleaned)
    if not match:
        raise ValueError(f"Invalid integer class: {text}")

    bits = int(match.group("bits"))
    signed = match.group("sign") == "i"
    endian = match.group("endian") or "le"
    byte_order = "little" if endian == "le" else "big"
    normalized = f"{'i' if signed else 'u'}{bits}{endian}"
    return bits, signed, byte_order, normalized


def _parse_int_value(text: str, signed: bool, bits: int) -> int:
    if text is None:
        raise ValueError("Missing integer value")

    value_text = str(text).strip()
    try:
        value = int(value_text, 0)
    except ValueError:
        raise ValueError(f"Invalid integer value: {text}")

    if not signed and value < 0:
        raise ValueError(f"Negative value not allowed for u{bits}")

    return value


@tool
@idasync
def get_int(
    queries: Annotated[
        list[IntRead] | IntRead,
        "Integer read requests (ty, addr). ty: i8/u64/i16le/i16be/etc",
    ],
) -> list[IntReadResult]:
    """Read integer values from memory addresses"""
    if isinstance(queries, dict):
        queries = [queries]

    _validate_batch_item_limit(queries, "queries")
    max_read_bytes = _get_memory_limit("IDA_MCP_MAX_READ_BYTES", _DEFAULT_MAX_READ_BYTES)
    max_batch_bytes = _get_batch_byte_limit("IDA_MCP_MAX_BATCH_READ_BYTES", max_read_bytes)
    total_bytes_read = 0
    results = []
    for item in queries:
        addr = item.get("addr", "")
        ty = item.get("ty", "")

        try:
            bits, signed, byte_order, normalized = _parse_int_class(ty)
            size = bits // 8
            _check_batch_byte_budget(
                size,
                total_bytes_read,
                max_batch_bytes,
                "IDA_MCP_MAX_BATCH_READ_BYTES or IDA_MCP_MAX_READ_BYTES",
            )
            ea = parse_address(addr)
            data = read_bytes_bss_safe(ea, size)
            if len(data) != size:
                raise ValueError(f"Failed to read {size} bytes at {addr}")
            total_bytes_read += len(data)

            value = int.from_bytes(data, byte_order, signed=signed)
            results.append(
                {"addr": addr, "ty": normalized, "value": value}
            )
        except Exception as e:
            results.append({"addr": addr, "ty": ty, "value": None, "error": str(e)})

    return results


@tool
@idasync
def get_string(
    addrs: Annotated[list[str] | str, "Addresses to read strings from"],
) -> list[StringReadResult]:
    """Read strings from memory addresses"""
    addrs = normalize_list_input(addrs)
    _validate_batch_item_limit(addrs, "addresses")
    max_string_bytes = _get_memory_limit("IDA_MCP_MAX_STRING_BYTES", _DEFAULT_MAX_STRING_BYTES)
    max_batch_string_bytes = _get_batch_byte_limit(
        "IDA_MCP_MAX_BATCH_STRING_BYTES", max_string_bytes
    )
    total_bytes_read = 0
    results = []

    for addr in addrs:
        try:
            remaining = max_batch_string_bytes - total_bytes_read
            if remaining <= 0:
                raise ValueError(
                    f"Cumulative string read exceeds batch maximum {max_batch_string_bytes} bytes "
                    "(configure via IDA_MCP_MAX_BATCH_STRING_BYTES or IDA_MCP_MAX_STRING_BYTES)"
                )
            ea = parse_address(addr)
            raw = idaapi.get_strlit_contents(ea, -1, 0)
            if not raw:
                results.append(
                    {"addr": addr, "value": None, "error": "No string at address"}
                )
                continue
            effective_limit = min(max_string_bytes, remaining)
            truncated = len(raw) > effective_limit
            if truncated:
                raw = raw[:effective_limit]
            total_bytes_read += len(raw)
            value = raw.decode("utf-8", errors="replace")
            if truncated:
                value += f"... [truncated to {effective_limit} bytes]"
            results.append({"addr": addr, "value": value})
        except Exception as e:
            results.append({"addr": addr, "value": None, "error": str(e)})

    return results


def _read_global_variable_value(
    ea: int,
    max_read_bytes: int,
    remaining_bytes: int,
    max_string_bytes: int,
) -> tuple[str, int]:
    import ida_typeinf
    import ida_nalt
    import ida_bytes

    tif = ida_typeinf.tinfo_t()
    if not ida_nalt.get_tinfo(tif, ea):
        if not ida_bytes.has_any_name(ea):
            raise IDAError(f"Failed to get type information for variable at {ea:#x}")

        size = ida_bytes.get_item_size(ea)
        if size == 0:
            raise IDAError(f"Failed to get type information for variable at {ea:#x}")
    else:
        size = tif.get_size()

    if size == 0 and tif.is_array() and tif.get_array_element().is_decl_char():
        if remaining_bytes <= 0:
            raise ValueError(
                "Cumulative global value read exceeds batch maximum bytes "
                "(configure via IDA_MCP_MAX_BATCH_READ_BYTES or IDA_MCP_MAX_READ_BYTES)"
            )
        raw = idaapi.get_strlit_contents(ea, -1, 0)
        if not raw:
            return '""', 0
        effective_limit = min(max_string_bytes, remaining_bytes)
        truncated = len(raw) > effective_limit
        if truncated:
            raw = raw[:effective_limit]
        return_string = raw.decode("utf-8", errors="replace").strip()
        if truncated:
            return f'"{return_string}"... [truncated to {effective_limit} bytes]', len(raw)
        return f'"{return_string}"', len(raw)

    if size < 0:
        raise ValueError(f"Invalid size: {size} (must be non-negative)")
    scalar = size in (1, 2, 4, 8)
    max_preview = _get_memory_limit("IDA_MCP_MAX_GLOBAL_BYTES", _DEFAULT_MAX_GLOBAL_BYTES)
    read_size = size if scalar else min(size, max_preview)
    if read_size > max_read_bytes:
        raise ValueError(
            f"Requested size {read_size} exceeds maximum {max_read_bytes} bytes "
            "(configure via IDA_MCP_MAX_READ_BYTES)"
        )
    if read_size > remaining_bytes:
        raise ValueError(
            f"Requested size {read_size} exceeds remaining batch budget {remaining_bytes} bytes "
            "(configure via IDA_MCP_MAX_BATCH_READ_BYTES or IDA_MCP_MAX_READ_BYTES)"
        )

    if scalar:
        return hex(read_int_bss_safe(ea, size)), size
    raw_bytes = read_bytes_bss_safe(ea, read_size)
    preview = " ".join(hex(b) for b in raw_bytes)
    if read_size < size:
        preview += (
            f" ... [truncated: showing {read_size} of {size} bytes; "
            "use get_bytes for specific slices]"
        )
    return preview, len(raw_bytes)


def get_global_variable_value_internal(ea: int) -> str:
    max_read_bytes = _get_memory_limit("IDA_MCP_MAX_READ_BYTES", _DEFAULT_MAX_READ_BYTES)
    max_string_bytes = _get_memory_limit("IDA_MCP_MAX_STRING_BYTES", _DEFAULT_MAX_STRING_BYTES)
    value, _ = _read_global_variable_value(
        ea,
        max_read_bytes=max_read_bytes,
        remaining_bytes=max_read_bytes,
        max_string_bytes=max_string_bytes,
    )
    return value


@tool
@idasync
def get_global_value(
    queries: Annotated[
        list[str] | str, "Global variable addresses or names to read values from"
    ],
) -> list[GlobalValueResult]:
    """Read global variable values by address or symbol name."""
    from .utils import looks_like_address

    queries = normalize_list_input(queries)
    _validate_batch_item_limit(queries, "queries")
    max_read_bytes = _get_memory_limit("IDA_MCP_MAX_READ_BYTES", _DEFAULT_MAX_READ_BYTES)
    max_batch_bytes = _get_batch_byte_limit("IDA_MCP_MAX_BATCH_READ_BYTES", max_read_bytes)
    max_string_bytes = _get_memory_limit("IDA_MCP_MAX_STRING_BYTES", _DEFAULT_MAX_STRING_BYTES)
    total_bytes_read = 0
    results = []

    for query in queries:
        try:
            ea = idaapi.BADADDR

            # Try as address first if it looks like one
            if looks_like_address(query):
                try:
                    ea = parse_address(query)
                except Exception:
                    ea = idaapi.BADADDR

            # Fall back to name lookup
            if ea == idaapi.BADADDR:
                ea = idaapi.get_name_ea(idaapi.BADADDR, query)

            if ea == idaapi.BADADDR:
                results.append({"query": query, "value": None, "error": "Not found"})
                continue

            value, bytes_read = _read_global_variable_value(
                ea,
                max_read_bytes=max_read_bytes,
                remaining_bytes=max(0, max_batch_bytes - total_bytes_read),
                max_string_bytes=max_string_bytes,
            )
            total_bytes_read += bytes_read
            results.append({"query": query, "value": value})
        except Exception as e:
            results.append({"query": query, "value": None, "error": str(e)})

    return results


# ============================================================================
# Batch Data Operations
# ============================================================================


@tool
@idasync
def patch(
    patches: Annotated[
        list[MemoryPatch] | MemoryPatch,
        "Memory patch operations ({addr, data}) with hex byte strings",
    ],
) -> list[PatchResult]:
    """Patch bytes at memory addresses with hex data"""
    if isinstance(patches, dict):
        patches = [patches]

    results = []

    for patch in patches:
        try:
            ea = parse_address(patch["addr"])
            data = bytes.fromhex(patch["data"])

            if not ida_bytes.is_mapped(ea):
                raise ValueError(f"Address not mapped: {patch['addr']}")

            ida_bytes.patch_bytes(ea, data)
            results.append(
                {"addr": patch["addr"], "size": len(data)}
            )

        except Exception as e:
            results.append({"addr": patch.get("addr"), "size": 0, "error": str(e)})

    return results


@tool
@idasync
def put_int(
    items: Annotated[
        list[IntWrite] | IntWrite,
        "Integer write requests (ty, addr, value). value is a string; supports 0x.. and negatives",
    ],
) -> list[IntWriteResult]:
    """Write integer values to memory addresses"""
    if isinstance(items, dict):
        items = [items]

    results = []
    for item in items:
        addr = item.get("addr", "")
        ty = item.get("ty", "")
        value_text = item.get("value")

        try:
            bits, signed, byte_order, normalized = _parse_int_class(ty)
            value = _parse_int_value(value_text, signed, bits)
            size = bits // 8
            try:
                data = value.to_bytes(size, byte_order, signed=signed)
            except OverflowError:
                raise ValueError(f"Value {value_text} does not fit in {normalized}")

            ea = parse_address(addr)
            if not ida_bytes.is_mapped(ea):
                raise ValueError(f"Address not mapped: {addr}")
            ida_bytes.patch_bytes(ea, data)
            results.append(
                {
                    "addr": addr,
                    "ty": normalized,
                    "value": str(value_text),
                }
            )
        except Exception as e:
            results.append(
                {
                    "addr": addr,
                    "ty": ty,
                    "value": str(value_text) if value_text is not None else None,
                    "error": str(e),
                }
            )

    return results
