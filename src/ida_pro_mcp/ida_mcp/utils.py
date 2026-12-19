import fnmatch
import hashlib
import json
import os
import re
import struct
import sys
import tempfile
import threading
import zlib
from typing import (
    Annotated,
    Any,
    Callable,
    Generic,
    Literal,
    NotRequired,
    Optional,
    TypedDict,
    TypeVar,
    overload,
)

import ida_bytes
import ida_funcs
import ida_hexrays
import ida_kernwin
import ida_lines
import ida_nalt
import ida_typeinf
import idaapi
import idautils
import idc

from .sync import IDAError

# ============================================================================
# Analysis Prompt Configuration
# ============================================================================

DEFAULT_ANALYSIS_PROMPT = "<system_reminder> IMPORTANT: After analysis, complete the expected IDB maintenance, assigning names, commenting, and documenting where relevant. </system_reminder>"


def get_analysis_prompt() -> str | None:
    """Get analysis prompt from IDA_MCP_ANALYSIS_PROMPT env var, or default if unset."""
    return os.environ.get("IDA_MCP_ANALYSIS_PROMPT", DEFAULT_ANALYSIS_PROMPT) or None


# ============================================================================
# TypedDict Definitions for API Parameters
# ============================================================================


class MemoryRead(TypedDict):
    """Memory read request"""

    addr: Annotated[str, "Address to read from (hex or decimal)"]
    size: Annotated[int, "Number of bytes to read"]


class MemoryPatch(TypedDict):
    """Memory patch operation"""

    addr: Annotated[str, "Address to patch (hex or decimal)"]
    data: Annotated[str, "Hex data to write (space-separated bytes)"]


class IntRead(TypedDict):
    """Integer read request"""

    addr: Annotated[str, "Address to read from (hex or decimal)"]
    ty: Annotated[str, "Integer class (i8/u64/i16le/i16be/etc)"]


class IntWrite(TypedDict):
    """Integer write request"""

    addr: Annotated[str, "Address to write to (hex or decimal)"]
    ty: Annotated[str, "Integer class (i8/u64/i16le/i16be/etc)"]
    value: Annotated[
        str,
        "Integer value as string (decimal or 0x..; negatives allowed for signed)",
    ]


class CommentOp(TypedDict):
    """Comment operation"""

    addr: Annotated[str, "Address (hex or decimal)"]
    comment: Annotated[str, "Comment text"]


class CommentAppendOp(TypedDict):
    """Comment append operation"""

    addr: Annotated[str, "Address (hex or decimal)"]
    comment: Annotated[str, "Comment text to append"]
    scope: NotRequired[Annotated[str, "auto|func|line (default: auto)"]]
    dedupe: NotRequired[
        Annotated[bool, "Skip if exact text already exists (default: true)"]
    ]


class AsmPatchOp(TypedDict):
    """Assembly patch operation"""

    addr: Annotated[str, "Address (hex or decimal)"]
    asm: Annotated[str, "Assembly instruction(s), semicolon-separated"]


class FunctionRename(TypedDict):
    """Function rename operation"""

    addr: Annotated[str, "Function address (hex or decimal)"]
    name: Annotated[str, "New function name"]


class GlobalRename(TypedDict):
    """Global variable rename operation"""

    old: Annotated[str, "Current variable name"]
    new: Annotated[str, "New variable name"]


class LocalRename(TypedDict):
    """Local variable rename operation"""

    func_addr: Annotated[str, "Function address"]
    old: Annotated[str, "Current variable name"]
    new: Annotated[str, "New variable name"]


class StackRename(TypedDict):
    """Stack variable rename operation"""

    func_addr: Annotated[str, "Function address"]
    old: Annotated[str, "Current variable name"]
    new: Annotated[str, "New variable name"]


class RenameBatch(TypedDict, total=False):
    """Batch rename operations across all entity types.

    At least one of func/data/local/stack should be present.
    """

    func: Annotated[
        list[FunctionRename] | FunctionRename, "Function rename operations"
    ]
    data: Annotated[
        list[GlobalRename] | GlobalRename, "Global/data variable rename operations"
    ]
    local: Annotated[
        list[LocalRename] | LocalRename, "Local variable rename operations"
    ]
    stack: Annotated[
        list[StackRename] | StackRename, "Stack variable rename operations"
    ]
    stop_on_error: Annotated[bool, "Stop on first failure"]
    dry_run: Annotated[bool, "Validate only, no changes"]
    allow_overwrite: Annotated[bool, "Force overwrite existing names"]


class StructFieldQuery(TypedDict):
    """Struct field query for xrefs"""

    struct: Annotated[str, "Structure name"]
    field: Annotated[str, "Field name"]


class XrefQuery(TypedDict):
    """Generic cross-reference query"""

    addr: Annotated[str, "Address or name"]
    direction: NotRequired[Annotated[str, "to|from|both (default: both)"]]
    xref_type: NotRequired[Annotated[str, "any|code|data (default: any)"]]
    offset: NotRequired[Annotated[int, "Start index (default: 0)"]]
    count: NotRequired[Annotated[int, "Max results (default: 200, max: 5000)"]]
    include_fn: NotRequired[Annotated[bool, "Include function metadata"]]
    dedup: NotRequired[Annotated[bool, "Deduplicate by addr/type"]]
    sort_by: NotRequired[Annotated[str, "Sort: addr|type"]]
    descending: NotRequired[Annotated[bool, "Descending"]]


class ListQuery(TypedDict, total=False):
    """Pagination query for listing operations"""

    filter: Annotated[str, "Glob filter"]
    offset: Annotated[int, "Start index"]
    count: Annotated[int, "Max results (0=all)"]


class FunctionQuery(TypedDict, total=False):
    """Function query with richer filtering"""

    filter: Annotated[str, "Name glob/regex"]
    name_regex: Annotated[str, "Name regex"]
    min_size: Annotated[int, "Min size in bytes"]
    max_size: Annotated[int, "Max size in bytes"]
    has_type: Annotated[bool, "Require type info"]
    offset: Annotated[int, "Start index"]
    count: Annotated[int, "Max results (0=all)"]
    sort_by: Annotated[str, "Sort: addr|name|size"]
    descending: Annotated[bool, "Descending"]


class EntityQuery(TypedDict):
    """Generic IDB entity query with filtering, projection, and pagination"""

    kind: Annotated[str, "functions|globals|imports|strings|names"]
    filter: NotRequired[Annotated[str, "Glob/regex filter"]]
    regex: NotRequired[Annotated[str, "Regex on primary text field"]]
    min_addr: NotRequired[Annotated[str, "Min address bound"]]
    max_addr: NotRequired[Annotated[str, "Max address bound"]]
    segment: NotRequired[Annotated[str, "Segment filter"]]
    module: NotRequired[Annotated[str, "Import module filter"]]
    offset: NotRequired[Annotated[int, "Start index"]]
    count: NotRequired[Annotated[int, "Max results (0=all)"]]
    sort_by: NotRequired[Annotated[str, "Sort: addr|name|size|length"]]
    descending: NotRequired[Annotated[bool, "Descending"]]
    fields: NotRequired[Annotated[list[str], "Projection field list"]]


class FuncProfileQuery(TypedDict, total=False):
    """Function profiling query with pagination and optional detail lists.

    All fields are optional - omit addr to profile all functions.
    """

    addr: Annotated[str, "Function address or name (omit or '*' for all)"]
    filter: Annotated[str, "Name glob/regex"]
    offset: Annotated[int, "Start index"]
    count: Annotated[int, "Max results (0=all)"]
    sort_by: Annotated[str, "Sort: addr|name|size"]
    descending: Annotated[bool, "Descending"]
    include_lists: Annotated[bool, "Include callers/callees/strings/constants"]
    max_items: Annotated[int, "Max items per list"]
    include_prototype: Annotated[bool, "Include prototype"]


class AnalyzeBatchQuery(TypedDict):
    """Comprehensive function analysis request"""

    addr: Annotated[str, "Function address or name"]
    include_decompile: NotRequired[Annotated[bool, "Include decompiler output"]]
    include_disasm: NotRequired[Annotated[bool, "Include disassembly"]]
    include_xrefs: NotRequired[Annotated[bool, "Include xrefs-to/from"]]
    include_callers: NotRequired[Annotated[bool, "Include callers"]]
    include_callees: NotRequired[Annotated[bool, "Include callees"]]
    include_strings: NotRequired[Annotated[bool, "Include strings"]]
    include_constants: NotRequired[Annotated[bool, "Include constants"]]
    include_basic_blocks: NotRequired[Annotated[bool, "Include basic blocks"]]
    include_proto: NotRequired[Annotated[bool, "Include prototype"]]
    max_disasm_insns: NotRequired[Annotated[int, "Max disasm instructions"]]
    max_callers: NotRequired[Annotated[int, "Max callers"]]
    max_callees: NotRequired[Annotated[int, "Max callees"]]
    max_strings: NotRequired[Annotated[int, "Max strings"]]
    max_constants: NotRequired[Annotated[int, "Max constants"]]
    max_blocks: NotRequired[Annotated[int, "Max blocks"]]


class ImportQuery(TypedDict, total=False):
    """Import query with filtering and pagination"""

    filter: Annotated[str, "Name glob/regex"]
    module: Annotated[str, "Module glob/regex"]
    offset: Annotated[int, "Start index"]
    count: Annotated[int, "Max results (0=all)"]


class TypeInspectQuery(TypedDict):
    """Type inspection request"""

    name: Annotated[str, "Type name"]
    include_members: NotRequired[Annotated[bool, "Include UDT member details"]]
    max_members: NotRequired[Annotated[int, "Max members"]]


class TypeQuery(TypedDict, total=False):
    """Type catalog query with filtering, pagination, and optional relationships"""

    filter: Annotated[str, "Name glob/regex"]
    kind: Annotated[str, "any|struct|union|enum|typedef|func|ptr|udt"]
    offset: Annotated[int, "Start index"]
    count: Annotated[int, "Max results (0=all)"]
    sort_by: Annotated[str, "Sort: name|size|ordinal"]
    descending: Annotated[bool, "Descending"]
    include_decl: Annotated[bool, "Include declaration text"]
    include_members: Annotated[bool, "Include UDT member details"]
    max_members: Annotated[int, "Max members per UDT"]
    include_relationships: Annotated[bool, "Include related type names"]


class BreakpointOp(TypedDict):
    """Debugger breakpoint operation"""

    addr: Annotated[str, "Breakpoint address (hex or decimal)"]
    enabled: Annotated[bool, "Enable (true) or disable (false)"]


class BreakpointConditionBase(TypedDict):
    """Debugger breakpoint condition operation"""

    addr: Annotated[str, "Breakpoint address (hex or decimal)"]


class BreakpointConditionOp(BreakpointConditionBase, total=False):
    condition: Annotated[
        Optional[str], "Breakpoint condition expression; null/empty clears it"
    ]
    language: Annotated[
        Optional[str],
        "Condition language ('idc', 'python', or exact IDA extlang name); null preserves current/default",
    ]
    low_level: Annotated[bool, "Set a low-level/server-side condition when true"]


class InsnPattern(TypedDict, total=False):
    """Instruction pattern for operand search"""

    mnem: Annotated[str, "Mnemonic to match"]
    op0: Annotated[int, "Match first operand"]
    op1: Annotated[int, "Match second operand"]
    op2: Annotated[int, "Match third operand"]
    op_any: Annotated[int, "Match any operand"]
    func: Annotated[str, "Scope: function address"]
    segment: Annotated[str, "Scope: segment name"]
    start: Annotated[str, "Scope: start address"]
    end: Annotated[str, "Scope: end address (exclusive)"]
    offset: Annotated[int, "Start index"]
    count: Annotated[int, "Max matches (max: 5000)"]
    max_scan_insns: Annotated[int, "Max instructions to scan"]
    include_fn: Annotated[bool, "Include function metadata"]
    include_disasm: Annotated[bool, "Include disassembly text"]
    allow_broad: Annotated[bool, "Allow scopeless scan"]


class NumberConversion(TypedDict, total=False):
    """Number conversion request"""

    text: Annotated[str, "Number string to convert"]
    size: Annotated[int, "Byte size for conversion (omit for auto)"]


class StructRead(TypedDict, total=False):
    """Structure read request

    Address is required. Struct name is optional - if omitted, will attempt
    to auto-detect from type information already applied at the address.
    """

    addr: Annotated[str, "Address"]
    struct: Annotated[NotRequired[str], "Struct name (auto-detect if omitted)"]


class TypeEdit(TypedDict):
    """Type application operation"""

    addr: Annotated[str, "Address (function, global, or stack frame)"]
    ty: NotRequired[Annotated[str, "Type name or declaration"]]
    name: NotRequired[Annotated[str, "Variable/function name"]]
    kind: NotRequired[Annotated[str, "Entity kind (auto-detected)"]]
    signature: NotRequired[Annotated[str, "Function signature"]]
    variable: NotRequired[Annotated[str, "Local variable name"]]


class EnumMemberUpsert(TypedDict, total=False):
    """Enum member upsert operation"""

    name: Annotated[str, "Enum member name"]
    value: Annotated[int | str, "Enum member value"]


class EnumUpsert(TypedDict, total=False):
    """Enum create/update operation"""

    name: Annotated[str, "Enum type name"]
    members: Annotated[list[EnumMemberUpsert] | EnumMemberUpsert, "Members to upsert"]
    bitfield: Annotated[bool, "Bitfield enum"]


class TypeApplyBatch(TypedDict):
    """Batch type application configuration"""

    edits: Annotated[list[TypeEdit] | TypeEdit, "Type edits to apply"]
    stop_on_error: NotRequired[Annotated[bool, "Stop on first failure"]]


class StackVarDecl(TypedDict):
    """Stack variable declaration"""

    addr: Annotated[str, "Function address"]
    offset: Annotated[str, "Stack offset"]
    name: Annotated[str, "Variable name"]
    ty: Annotated[str, "Type name"]


class StackVarDelete(TypedDict):
    """Stack variable deletion"""

    addr: Annotated[str, "Function address"]
    name: Annotated[str, "Variable name"]


class DefineOp(TypedDict, total=False):
    """Define function/code operation"""

    addr: Annotated[
        str, "Address to define (hex or decimal). Use 'start:end' for explicit bounds."
    ]
    end: Annotated[str, "Optional end address for explicit bounds"]


class UndefineOp(TypedDict, total=False):
    """Undefine operation"""

    addr: Annotated[str, "Address to undefine (hex or decimal)"]
    end: Annotated[str, "Optional end address"]
    size: Annotated[int, "Optional size in bytes"]


# ============================================================================
# TypedDict Definitions for Results
# ============================================================================


class Metadata(TypedDict):
    path: str
    module: str
    base: str
    size: str
    md5: str
    sha256: str
    crc32: str
    filesize: str


class Function(TypedDict):
    addr: str
    name: str
    size: str


class ConvertedNumber(TypedDict):
    decimal: str
    hexadecimal: str
    bytes: str
    ascii: Optional[str]
    binary: str


class Global(TypedDict):
    addr: str
    name: str


class Import(TypedDict):
    addr: str
    imported_name: str
    module: str


class String(TypedDict):
    addr: str
    length: int
    string: str


class Segment(TypedDict):
    name: str
    start: str
    end: str
    size: str
    permissions: str


class Ref(TypedDict):
    addr: str
    name: str
    string: NotRequired[str]


class DisassemblyLine(TypedDict):
    segment: NotRequired[str]
    addr: str
    label: NotRequired[str]
    instruction: str
    comments: NotRequired[list[str]]
    refs: NotRequired[list[Ref]]


class Argument(TypedDict):
    name: str
    type: str


class StackFrameVariable(TypedDict):
    name: str
    offset: str
    size: str
    type: str


class DisassemblyFunction(TypedDict):
    name: str
    start_ea: str
    segment: NotRequired[str]
    return_type: NotRequired[str]
    arguments: NotRequired[list[Argument]]
    stack_frame: NotRequired[list[StackFrameVariable]]
    lines: list[DisassemblyLine]


class Xref(TypedDict):
    addr: str
    type: str
    fn: Optional[Function]


class StructureMember(TypedDict):
    name: str
    offset: str
    size: str
    type: str


class StructureDefinition(TypedDict):
    name: str
    size: str
    members: list[StructureMember]


class RegisterValue(TypedDict):
    name: str
    value: str


class ThreadRegisters(TypedDict):
    thread_id: int
    registers: list[RegisterValue]


class Breakpoint(TypedDict):
    addr: str
    enabled: bool
    condition: Optional[str]
    language: Optional[str]


class FunctionAnalysis(TypedDict):
    addr: str
    name: Optional[str]
    code: Optional[str]
    asm: Optional[str]
    xto: list[Xref]
    xfrom: list[Xref]
    callees: list[dict]
    callers: list[Function]
    strings: list[String]
    constants: list[dict]
    blocks: list[dict]
    error: Optional[str]
    prompt: Optional[str]


class PatternMatch(TypedDict):
    pattern: str
    matches: list[str]
    count: int


class CodePattern(TypedDict):
    mnemonic: str
    operands: NotRequired[list[str]]


class BasicBlock(TypedDict):
    start: str
    end: str
    size: int
    type: int
    successors: list[str]
    predecessors: list[str]


T = TypeVar("T")


class Page(TypedDict, Generic[T]):
    data: list[T]
    next_offset: Optional[int]


# ============================================================================
# Helper Functions
# ============================================================================


def get_image_size() -> int:
    from . import compat

    omin_ea = compat.inf_get_omin_ea()
    omax_ea = compat.inf_get_omax_ea()

    image_size = omax_ea - omin_ea
    header = idautils.peutils_t().header()
    if header and header[:4] == b"PE\0\0":
        image_size = struct.unpack("<I", header[0x50:0x54])[0]
    return image_size


def parse_address(addr: str | int) -> int:
    if isinstance(addr, int):
        return addr
    try:
        return int(addr, 0)
    except ValueError:
        # Try name-to-address resolution before failing
        try:
            import idaapi

            ea = idaapi.get_name_ea(idaapi.BADADDR, addr.strip())
            if ea != idaapi.BADADDR:
                return ea
        except ImportError:
            pass
        for ch in addr:
            if ch not in "0123456789abcdefABCDEF":
                raise IDAError(f"Not found: {addr!r}")
        raise IDAError(f"Failed to parse address (missing 0x prefix): {addr}")


def _env_int_util(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
        return val if val > 0 else default
    except ValueError:
        return default


DEFAULT_MAX_PAGE_SIZE = 5000


def read_bytes_bss_safe(ea: int, size: int) -> bytes:
    """Read `size` bytes starting at `ea`, substituting 0 for unloaded bytes.

    Unloaded bytes in BSS-like sections are zero at runtime by every mainstream
    loader, but ida_bytes.get_byte() returns 0xFF as a sentinel for them. Patch
    that here so reads of globals in .bss return the real zero-initialized
    value instead of 0xff garbage.
    """
    if size <= 0:
        return b""

    get_bytes_fn = getattr(ida_bytes, "get_bytes", None)
    if callable(get_bytes_fn):
        # In IDA, get_bytes(ea, size) without GMB_READALL returns bytes only
        # when all bytes in [ea, ea + size) are loaded, and None otherwise.
        raw = get_bytes_fn(ea, size)
        if isinstance(raw, (bytes, bytearray)) and len(raw) == size:
            return bytes(raw)

        # Fallback for partially loaded / BSS-spanning ranges: bulk read with
        # GMB_READALL when available, then zero out only unloaded offsets.
        gmb_readall = getattr(ida_bytes, "GMB_READALL", None)
        if gmb_readall is not None:
            try:
                raw_all = get_bytes_fn(ea, size, gmb_readall)
            except TypeError:
                raw_all = None
            if isinstance(raw_all, (bytes, bytearray)) and len(raw_all) == size:
                out = bytearray(raw_all)
                for i in range(size):
                    if not ida_bytes.is_loaded(ea + i):
                        out[i] = 0
                return bytes(out)

    out = bytearray(size)
    for i in range(size):
        if ida_bytes.is_loaded(ea + i):
            out[i] = ida_bytes.get_byte(ea + i)
    return bytes(out)


def read_int_bss_safe(ea: int, size: int) -> int:
    """Read an integer of `size` bytes at `ea`, honoring IDB endianness.

    Returns 0 if the byte at `ea` is not loaded (BSS / zero-initialized region).
    Uses IDA's native sized readers (get_byte/word/dword/qword) for loaded
    bytes so the result respects the database endianness.
    """
    if not ida_bytes.is_loaded(ea):
        return 0
    if size == 1:
        return ida_bytes.get_byte(ea)
    if size == 2:
        return ida_bytes.get_word(ea)
    if size == 4:
        return ida_bytes.get_dword(ea)
    if size == 8:
        return ida_bytes.get_qword(ea)
    raise ValueError(f"unsupported integer size: {size}")


def normalize_list_input(value: list | str) -> list:
    """Normalize input to list - accepts list or comma-separated string"""
    if isinstance(value, list):
        return value
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    return [value]


def normalize_dict_list(
    value: list[dict] | dict | str | list[str] | Any,
    string_parser: Optional[Callable[[str], dict]] = None,
) -> list[dict]:
    """Normalize input to list[dict] with optional string parsing

    Args:
        value: Input value (dict, list[dict], str, list[str], or any)
        string_parser: Optional function to convert string → dict
                      If None, strings → empty dict

    Flow:
        dict → [dict]
        str → split by ',' → list[str] → map(string_parser) → list[dict]
        list[str] → map(string_parser) → list[dict]
        list[dict] → list[dict]
        Any → [{}]
    """
    if isinstance(value, dict):
        return [value]
    elif isinstance(value, list):
        if not value:
            return [{}]
        # Check if list[str] or list[dict]
        if all(isinstance(item, dict) for item in value):
            return value
        elif all(isinstance(item, str) for item in value):
            # list[str] → map with parser
            if string_parser:
                return [string_parser(s.strip()) for s in value if s.strip()]
            return [{}]
        else:
            # Mixed types - filter dicts only
            return [item for item in value if isinstance(item, dict)] or [{}]
    elif isinstance(value, str):
        # Try JSON parse first
        try:
            parsed = json.loads(value)
            if isinstance(parsed, dict):
                return [parsed]
            elif isinstance(parsed, list):
                return parsed
        except (json.JSONDecodeError, ValueError):
            pass

        # Not JSON - split by comma and parse
        parts = [s.strip() for s in value.split(",") if s.strip()]
        if not parts:
            return [{}]

        if string_parser:
            return [string_parser(part) for part in parts]
        return [{}]
    else:
        # Any other type → empty dict
        return [{}]


def looks_like_address(s: str) -> bool:
    """Check if string looks like an address (0x prefix or all hex chars)"""
    if s.startswith("0x") or s.startswith("0X"):
        return True
    # All hex chars and at least 4 chars → likely address
    if len(s) >= 4 and all(c in "0123456789abcdefABCDEF" for c in s):
        return True
    return False


@overload
def get_function(addr: int, *, raise_error: Literal[True]) -> Function: ...


@overload
def get_function(addr: int) -> Function: ...


@overload
def get_function(addr: int, *, raise_error: Literal[False]) -> Optional[Function]: ...


def get_function(addr, *, raise_error=True):
    from . import compat

    fn = idaapi.get_func(addr)
    if fn is None:
        if raise_error:
            raise IDAError(f"No function found at address {hex(addr)}")
        return None

    name = compat.get_func_name(fn)

    return Function(addr=hex(fn.start_ea), name=name, size=hex(fn.end_ea - fn.start_ea))


def get_prototype(fn: ida_funcs.func_t) -> Optional[str]:
    from . import compat

    prototype = compat.get_func_prototype(fn)
    if prototype is not None:
        return str(prototype)

    # Fallback: try idc.get_type
    try:
        return idc.get_type(fn.start_ea)
    except Exception:
        pass

    return None


DEMANGLED_TO_EA = {}


def create_demangled_to_ea_map():
    for ea in idautils.Functions():
        demangled = idaapi.demangle_name(idc.get_name(ea, 0), idaapi.MNG_NODEFINIT)
        if demangled:
            DEMANGLED_TO_EA[demangled] = ea


def get_type_by_name(type_name: str) -> ida_typeinf.tinfo_t:
    # 8-bit integers
    if type_name in ("int8", "__int8", "int8_t", "char", "signed char"):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_INT8)
    elif type_name in ("uint8", "__uint8", "uint8_t", "unsigned char", "byte", "BYTE"):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_UINT8)
    # 16-bit integers
    elif type_name in (
        "int16",
        "__int16",
        "int16_t",
        "short",
        "short int",
        "signed short",
        "signed short int",
    ):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_INT16)
    elif type_name in (
        "uint16",
        "__uint16",
        "uint16_t",
        "unsigned short",
        "unsigned short int",
        "word",
        "WORD",
    ):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_UINT16)
    # 32-bit integers
    elif type_name in (
        "int32",
        "__int32",
        "int32_t",
        "int",
        "signed int",
        "long",
        "long int",
        "signed long",
        "signed long int",
    ):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_INT32)
    elif type_name in (
        "uint32",
        "__uint32",
        "uint32_t",
        "unsigned int",
        "unsigned long",
        "unsigned long int",
        "dword",
        "DWORD",
    ):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_UINT32)
    # 64-bit integers
    elif type_name in (
        "int64",
        "__int64",
        "int64_t",
        "signed __int64",
        "long long",
        "long long int",
        "signed long long",
        "signed long long int",
    ):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_INT64)
    elif type_name in (
        "uint64",
        "__uint64",
        "uint64_t",
        "unsigned int64",
        "unsigned __int64",
        "unsigned long long",
        "unsigned long long int",
        "qword",
        "QWORD",
    ):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_UINT64)
    # 128-bit integers
    elif type_name in ("int128", "__int128", "int128_t", "__int128_t"):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_INT128)
    elif type_name in (
        "uint128",
        "__uint128",
        "uint128_t",
        "__uint128_t",
        "unsigned int128",
    ):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_UINT128)
    # Floating point types
    elif type_name in ("float",):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_FLOAT)
    elif type_name in ("double",):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_DOUBLE)
    elif type_name in ("long double", "ldouble"):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_LDOUBLE)
    # Boolean type
    elif type_name in ("bool", "_Bool", "boolean"):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_BOOL)
    # Void type
    elif type_name in ("void",):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_VOID)
    # Named types
    tif = ida_typeinf.tinfo_t()
    if tif.get_named_type(None, type_name, ida_typeinf.BTF_STRUCT):
        return tif
    if tif.get_named_type(None, type_name, ida_typeinf.BTF_TYPEDEF):
        return tif
    if tif.get_named_type(None, type_name, ida_typeinf.BTF_ENUM):
        return tif
    if tif.get_named_type(None, type_name, ida_typeinf.BTF_UNION):
        return tif

    # Try parse_decl for arbitrary type expressions (works in IDA 9.0+)
    tif = ida_typeinf.tinfo_t()
    flags = ida_typeinf.PT_SIL | ida_typeinf.PT_TYP
    candidate = type_name if type_name.endswith(";") else type_name + ";"
    if ida_typeinf.parse_decl(tif, None, candidate, flags) is not None and not tif.empty():
        return tif

    raise IDAError(f"Unable to retrieve {type_name} type info object")


def resolve_page_bounds(offset: int, count: int) -> tuple[int, int]:
    """Clamp pagination offset/count consistently with IDA_MCP_MAX_PAGE_SIZE."""
    max_page_size = _env_int_util("IDA_MCP_MAX_PAGE_SIZE", DEFAULT_MAX_PAGE_SIZE)
    if offset < 0:
        offset = 0
    if count <= 0:
        eff_count = max_page_size
    else:
        eff_count = min(count, max_page_size)
    return offset, eff_count


def paginate(data: list[T], offset: int, count: int) -> Page[T]:
    offset, eff_count = resolve_page_bounds(offset, count)
    if count <= 0:
        eff_count = min(max(0, len(data) - offset), eff_count)
    next_offset = offset + eff_count
    if next_offset >= len(data):
        next_offset = None
    return {
        "data": data[offset : offset + eff_count],
        "next_offset": next_offset,
    }


_MAX_SAFE_REGEX_LENGTH = 512
_MAX_SAFE_GLOB_LENGTH = 512

try:
    from re import _parser as _re_parser  # type: ignore[attr-defined]
except ImportError:  # pragma: no cover - Python < 3.11 fallback
    import sre_parse as _re_parser  # type: ignore[no-redef]


_REGEX_REPEAT_OPS = frozenset(
    op
    for op in (
        getattr(_re_parser, "MAX_REPEAT", None),
        getattr(_re_parser, "MIN_REPEAT", None),
        getattr(_re_parser, "POSSESSIVE_REPEAT", None),
    )
    if op is not None
)
_REGEX_BACKREF_OPS = frozenset(
    op
    for op in (
        getattr(_re_parser, "GROUPREF", None),
        getattr(_re_parser, "GROUPREF_EXISTS", None),
        getattr(_re_parser, "GROUPREF_IGNORE", None),
        getattr(_re_parser, "GROUPREF_LOC_IGNORE", None),
        getattr(_re_parser, "GROUPREF_UNI_IGNORE", None),
    )
    if op is not None
)
_REGEX_SUBPATTERN_OP = getattr(_re_parser, "SUBPATTERN", None)
_REGEX_BRANCH_OP = getattr(_re_parser, "BRANCH", None)
_REGEX_ATOMIC_GROUP_OP = getattr(_re_parser, "ATOMIC_GROUP", None)
_REGEX_AT_OP = getattr(_re_parser, "AT", None)
_REGEX_LITERAL_OP = getattr(_re_parser, "LITERAL", None)
_REGEX_NOT_LITERAL_OP = getattr(_re_parser, "NOT_LITERAL", None)
_REGEX_ANY_OP = getattr(_re_parser, "ANY", None)
_REGEX_IN_OP = getattr(_re_parser, "IN", None)
_REGEX_NEGATE_OP = getattr(_re_parser, "NEGATE", None)
_REGEX_RANGE_OP = getattr(_re_parser, "RANGE", None)
_REGEX_CATEGORY_OP = getattr(_re_parser, "CATEGORY", None)
_REGEX_ASSERT_OPS = frozenset(
    op
    for op in (
        getattr(_re_parser, "ASSERT", None),
        getattr(_re_parser, "ASSERT_NOT", None),
    )
    if op is not None
)
_REGEX_MAXREPEAT = getattr(_re_parser, "MAXREPEAT", 2**32 - 1)

_ASCII_DIGITS = frozenset(range(ord("0"), ord("9") + 1))
_ASCII_SPACE = frozenset(ord(c) for c in " \t\n\r\f\v")
_ASCII_WORD = frozenset(
    ord(c)
    for c in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
)
_REGEX_CATEGORY_CHARSETS: dict[Any, tuple[bool, frozenset[int]]] = {
    k: v
    for k, v in (
        (getattr(_re_parser, "CATEGORY_DIGIT", None), (False, _ASCII_DIGITS)),
        (getattr(_re_parser, "CATEGORY_NOT_DIGIT", None), (True, _ASCII_DIGITS)),
        (getattr(_re_parser, "CATEGORY_SPACE", None), (False, _ASCII_SPACE)),
        (getattr(_re_parser, "CATEGORY_NOT_SPACE", None), (True, _ASCII_SPACE)),
        (getattr(_re_parser, "CATEGORY_WORD", None), (False, _ASCII_WORD)),
        (getattr(_re_parser, "CATEGORY_NOT_WORD", None), (True, _ASCII_WORD)),
    )
    if k is not None
}

_RegexCharset = tuple[bool, frozenset[int]] | None


def _expand_ascii_case(code: int, ignorecase: bool) -> set[int] | None:
    if code > 127:
        return None
    if ignorecase:
        ch = chr(code)
        return {ord(ch.lower()), ord(ch.upper())}
    return {code}


def _atom_charset(op: Any, av: Any, flags: int) -> _RegexCharset:
    """Return (negated, ascii_codes) for a single-char AST atom, or None if universal/unknown."""
    ignorecase = bool(flags & re.IGNORECASE)
    if op == _REGEX_LITERAL_OP:
        chars = _expand_ascii_case(av, ignorecase)
        return (False, frozenset(chars)) if chars is not None else None
    if op == _REGEX_NOT_LITERAL_OP:
        chars = _expand_ascii_case(av, ignorecase)
        return (True, frozenset(chars)) if chars is not None else None
    if op == _REGEX_ANY_OP:
        if flags & re.DOTALL:
            return None
        return (True, frozenset({ord("\n")}))
    if op == _REGEX_IN_OP:
        items = list(av)
        negated = bool(items and items[0][0] == _REGEX_NEGATE_OP)
        if negated:
            items = items[1:]
        chars: set[int] = set()
        for item_op, item_av in items:
            if item_op == _REGEX_LITERAL_OP:
                expanded = _expand_ascii_case(item_av, ignorecase)
                if expanded is None:
                    return None
                chars.update(expanded)
            elif item_op == _REGEX_RANGE_OP:
                lo, hi = item_av
                if hi > 127 or hi - lo > 128:
                    return None
                for c in range(lo, hi + 1):
                    expanded = _expand_ascii_case(c, ignorecase)
                    if expanded is None:
                        return None
                    chars.update(expanded)
            elif item_op == _REGEX_CATEGORY_OP:
                cat = _REGEX_CATEGORY_CHARSETS.get(item_av)
                if cat is None or cat[0]:
                    return None
                chars.update(cat[1])
            else:
                return None
        return (negated, frozenset(chars))
    return None


def _charsets_overlap(a: _RegexCharset, b: _RegexCharset) -> bool:
    """Conservatively return True if two regex charsets may match a common character."""
    if a is None or b is None:
        return True
    neg_a, set_a = a
    neg_b, set_b = b
    if not neg_a and not neg_b:
        return bool(set_a & set_b)
    if neg_a and neg_b:
        return True
    if neg_a and not neg_b:
        return not set_b.issubset(set_a)
    return not set_a.issubset(set_b)


def _subpattern_charset(nodes: Any, flags: int) -> _RegexCharset:
    """Return a conservative union charset for all characters a subpattern may consume."""
    combined_pos: set[int] = set()
    saw_atom = False
    for op, av in nodes:
        if op == _REGEX_AT_OP or op in _REGEX_ASSERT_OPS:
            continue
        if op == _REGEX_SUBPATTERN_OP:
            sub_flags = (flags | av[1]) & ~av[2]
            sub_cs = _subpattern_charset(av[3], sub_flags)
        elif op == _REGEX_ATOMIC_GROUP_OP:
            sub_cs = _subpattern_charset(av, flags)
        elif op == _REGEX_BRANCH_OP:
            sub_pos: set[int] = set()
            for branch in av[1]:
                b_cs = _subpattern_charset(branch, flags)
                if b_cs is None or b_cs[0]:
                    return None
                sub_pos.update(b_cs[1])
            sub_cs = (False, frozenset(sub_pos)) if sub_pos else None
        elif op in (
            _REGEX_LITERAL_OP,
            _REGEX_NOT_LITERAL_OP,
            _REGEX_ANY_OP,
            _REGEX_IN_OP,
        ):
            sub_cs = _atom_charset(op, av, flags)
        else:
            return None

        if sub_cs is None:
            return None
        if sub_cs[0]:
            if saw_atom:
                return None
            # Single negated atom is exact if no other atoms follow
            if len(nodes) == 1:
                return sub_cs
            return None
        combined_pos.update(sub_cs[1])
        saw_atom = True
    return (False, frozenset(combined_pos)) if saw_atom else None


def _validate_regex_ast(
    nodes: Any,
    *,
    in_quantifier: bool = False,
    in_multi_quantifier: bool = False,
    flags: int = 0,
    active_repeats: set[_RegexCharset] | None = None,
) -> set[_RegexCharset]:
    active: set[_RegexCharset] = (
        set() if active_repeats is None else set(active_repeats)
    )
    for op, av in nodes:
        if op in _REGEX_BACKREF_OPS:
            raise ValueError("Unsafe regex: backreferences are not allowed")
        if op in _REGEX_REPEAT_OPS:
            min_r, max_r, subpattern = av
            if in_quantifier:
                raise ValueError("Unsafe regex: nested quantifiers are not allowed")
            is_multi = max_r == _REGEX_MAXREPEAT or max_r > 1
            is_variable = max_r == _REGEX_MAXREPEAT or max_r > min_r
            _validate_regex_ast(
                subpattern,
                in_quantifier=True,
                in_multi_quantifier=is_multi,
                flags=flags,
            )
            cs = _subpattern_charset(subpattern, flags)
            if is_variable:
                if any(_charsets_overlap(prev, cs) for prev in active):
                    raise ValueError(
                        "Unsafe regex: chained overlapping quantifiers are not allowed"
                    )
            if min_r > 0:
                active = {prev for prev in active if _charsets_overlap(prev, cs)}
            if is_variable:
                active.add(cs)
        elif op == _REGEX_SUBPATTERN_OP:
            sub_flags = (flags | av[1]) & ~av[2]
            active = _validate_regex_ast(
                av[3],
                in_quantifier=in_quantifier,
                in_multi_quantifier=in_multi_quantifier,
                flags=sub_flags,
                active_repeats=active,
            )
        elif op == _REGEX_ATOMIC_GROUP_OP:
            active = _validate_regex_ast(
                av,
                in_quantifier=in_quantifier,
                in_multi_quantifier=in_multi_quantifier,
                flags=flags,
                active_repeats=active,
            )
        elif op == _REGEX_BRANCH_OP:
            if in_multi_quantifier:
                raise ValueError(
                    "Unsafe regex: alternation inside quantifier is not allowed"
                )
            merged_active: set[_RegexCharset] = set()
            for branch in av[1]:
                branch_active = _validate_regex_ast(
                    branch,
                    in_quantifier=in_quantifier,
                    in_multi_quantifier=in_multi_quantifier,
                    flags=flags,
                    active_repeats=active,
                )
                merged_active.update(branch_active)
            active = merged_active
        elif op in _REGEX_ASSERT_OPS:
            _validate_regex_ast(
                av[1],
                in_quantifier=in_quantifier,
                in_multi_quantifier=in_multi_quantifier,
                flags=flags,
            )
        elif op == _REGEX_AT_OP:
            continue
        elif op in (
            _REGEX_LITERAL_OP,
            _REGEX_NOT_LITERAL_OP,
            _REGEX_ANY_OP,
            _REGEX_IN_OP,
        ):
            if active:
                atom_cs = _atom_charset(op, av, flags)
                active = {prev for prev in active if _charsets_overlap(prev, atom_cs)}
    return active


def compile_safe_regex(
    pattern: str,
    flags: int = 0,
    max_length: int = _MAX_SAFE_REGEX_LENGTH,
) -> re.Pattern[str]:
    """Compile a user-supplied regex after enforcing length and linear-time AST bounds."""
    if not isinstance(pattern, str):
        raise ValueError("Regex pattern must be a string")
    if len(pattern) > max_length:
        raise ValueError(
            f"Regex pattern exceeds maximum length of {max_length} characters"
        )
    parsed = _re_parser.parse(pattern, flags)
    effective_flags = flags | getattr(getattr(parsed, "state", None), "flags", 0)
    _validate_regex_ast(parsed, flags=effective_flags)
    return re.compile(pattern, flags)


def compile_pattern_matcher(pattern: str) -> Callable[[str], bool]:
    """Compile a regex (/pat/flags), glob (* or ?), or case-insensitive substring matcher."""
    # Regex pattern: /pattern/flags
    if pattern.startswith("/") and pattern.count("/") >= 2:
        last_slash = pattern.rfind("/")
        body = pattern[1:last_slash]
        flag_str = pattern[last_slash + 1 :]

        flags = 0
        for ch in flag_str:
            if ch == "i":
                flags |= re.IGNORECASE
            elif ch == "m":
                flags |= re.MULTILINE
            elif ch == "s":
                flags |= re.DOTALL

        regex = compile_safe_regex(body, flags or re.IGNORECASE)
        return lambda text: bool(regex.search(text))

    # Glob pattern: contains * or ?
    if "*" in pattern or "?" in pattern:
        if len(pattern) > _MAX_SAFE_GLOB_LENGTH:
            raise ValueError(
                f"Glob pattern exceeds maximum length of {_MAX_SAFE_GLOB_LENGTH} characters"
            )
        collapsed = re.sub(r"\*{2,}", "*", pattern)
        glob_regex = re.compile(fnmatch.translate(os.path.normcase(collapsed.lower())))
        return lambda text: bool(glob_regex.match(os.path.normcase(text.lower())))

    pattern_lower = pattern.lower()
    return lambda text: pattern_lower in text.lower()


def pattern_filter(data: list[T], pattern: str, key: str) -> list[T]:
    if not pattern:
        return data

    matcher = compile_pattern_matcher(pattern)

    def get_value(item) -> str:
        try:
            v = item[key]
        except Exception:
            v = getattr(item, key, "")
        return "" if v is None else str(v)

    return [item for item in data if matcher(get_value(item))]


# ============================================================================
# Input File Hash Metadata (IDB-first with cached 1 MiB disk fallback)
# ============================================================================

_file_hash_cache_lock = threading.Lock()
_file_hash_cache: dict[tuple[str, str, int, int], dict[str, str]] = {}


def invalidate_file_hash_cache() -> None:
    """Drop cached disk fallback hashes (call on IDB close or switch)."""
    with _file_hash_cache_lock:
        _file_hash_cache.clear()


def _normalize_digest_hex(value: Any, expected_hex_len: int) -> str | None:
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        if len(value) * 2 != expected_hex_len:
            return None
        return value.hex().lower()
    if isinstance(value, str):
        text = value.strip().lower()
        if text.startswith("0x"):
            text = text[2:]
        if len(text) == expected_hex_len and all(
            ch in "0123456789abcdef" for ch in text
        ):
            return text
    return None


def _call_ida_nalt(attr: str) -> Any:
    fn = getattr(ida_nalt, attr, None)
    if not callable(fn):
        return None
    try:
        return fn()
    except Exception:
        return None


def get_input_file_hashes(
    *,
    include_crc32: bool = False,
    include_filesize: bool = False,
) -> dict[str, str]:
    """Return input file hashes/size from stored IDB metadata, with cached disk fallback."""
    requested = ["md5", "sha256"]
    if include_crc32:
        requested.append("crc32")
    if include_filesize:
        requested.append("filesize")

    result: dict[str, str] = {}

    md5_val = _normalize_digest_hex(_call_ida_nalt("retrieve_input_file_md5"), 32)
    if md5_val is not None:
        result["md5"] = md5_val

    sha256_val = _normalize_digest_hex(
        _call_ida_nalt("retrieve_input_file_sha256"), 64
    )
    if sha256_val is not None:
        result["sha256"] = sha256_val

    has_stored_digest = ("md5" in result) or ("sha256" in result)

    if include_crc32:
        raw_crc = _call_ida_nalt("retrieve_input_file_crc32")
        if (
            isinstance(raw_crc, int)
            and not isinstance(raw_crc, bool)
            and raw_crc >= 0
            and (raw_crc > 0 or has_stored_digest)
        ):
            result["crc32"] = hex(raw_crc & 0xFFFFFFFF)

    if include_filesize:
        raw_size = _call_ida_nalt("retrieve_input_file_size")
        if (
            isinstance(raw_size, int)
            and not isinstance(raw_size, bool)
            and raw_size >= 0
            and (raw_size > 0 or has_stored_digest)
        ):
            result["filesize"] = hex(raw_size)

    missing = [field for field in requested if field not in result]
    if not missing:
        return result

    input_path = _call_ida_nalt("get_input_file_path")
    if not input_path or not isinstance(input_path, str):
        for field in missing:
            result[field] = "unavailable"
        return result

    try:
        idb_path = idc.get_idb_path() or ""
    except Exception:
        idb_path = ""

    try:
        st = os.stat(input_path)
        cache_key = (idb_path, input_path, st.st_size, st.st_mtime_ns)
    except OSError:
        for field in missing:
            result[field] = "unavailable"
        return result

    with _file_hash_cache_lock:
        cached = _file_hash_cache.get(cache_key)
        if cached is not None:
            still_missing = []
            for field in missing:
                if field in cached:
                    result[field] = cached[field]
                else:
                    still_missing.append(field)
            missing = still_missing

    if not missing:
        return result

    need_md5 = "md5" in missing
    need_sha256 = "sha256" in missing
    need_crc32 = "crc32" in missing
    need_filesize = "filesize" in missing

    try:
        md5_hash = hashlib.md5() if need_md5 else None
        sha256_hash = hashlib.sha256() if need_sha256 else None
        crc = 0
        total_size = 0
        with open(input_path, "rb") as f:
            while chunk := f.read(1024 * 1024):
                if md5_hash is not None:
                    md5_hash.update(chunk)
                if sha256_hash is not None:
                    sha256_hash.update(chunk)
                if need_crc32:
                    crc = zlib.crc32(chunk, crc)
                if need_filesize:
                    total_size += len(chunk)

        computed: dict[str, str] = {}
        if md5_hash is not None:
            computed["md5"] = md5_hash.hexdigest()
        if sha256_hash is not None:
            computed["sha256"] = sha256_hash.hexdigest()
        if need_crc32:
            computed["crc32"] = hex(crc & 0xFFFFFFFF)
        if need_filesize:
            computed["filesize"] = hex(total_size)

        with _file_hash_cache_lock:
            entry = _file_hash_cache.setdefault(cache_key, {})
            entry.update(computed)
        result.update(computed)
    except Exception:
        for field in missing:
            result[field] = "unavailable"

    return result


def refresh_decompiler_widget():
    if not ida_hexrays.init_hexrays_plugin():
        return
    widget = ida_kernwin.get_current_widget()
    if widget is not None:
        vu = ida_hexrays.get_widget_vdui(widget)
        if vu is not None:
            vu.refresh_ctext()


def refresh_decompiler_ctext(fn_addr: int):
    if not ida_hexrays.init_hexrays_plugin():
        return
    error = ida_hexrays.hexrays_failure_t()
    cfunc: ida_hexrays.cfunc_t = ida_hexrays.decompile_func(
        fn_addr, error, ida_hexrays.DECOMP_WARNINGS
    )
    if cfunc:
        cfunc.refresh_func_ctext()


class my_modifier_t(ida_hexrays.user_lvar_modifier_t):
    def __init__(self, var_name: str, new_type: ida_typeinf.tinfo_t):
        ida_hexrays.user_lvar_modifier_t.__init__(self)
        self.var_name = var_name
        self.new_type = new_type

    def modify_lvars(self, lvinf):
        for lvar_saved in lvinf.lvvec:
            lvar_saved: ida_hexrays.lvar_saved_info_t
            if lvar_saved.name == self.var_name:
                lvar_saved.type = self.new_type
                return True
        return False


def hexrays_local_var_exists(func_ea: int, var_name: str) -> bool:
    """Return True if a Hex-Rays local variable exists in the decompiled function."""
    if not ida_hexrays.init_hexrays_plugin():
        return False
    try:
        cfunc = ida_hexrays.decompile(func_ea)
        if not cfunc:
            return False
        lvars = cfunc.get_lvars()
        for i in range(lvars.size()):
            if lvars[i].name == var_name:
                return True
    except Exception:
        return False
    return False


def parse_decls_ctypes(decls: str, hti_flags: int) -> tuple[int, list[str]]:
    if sys.platform == "win32":
        import ctypes

        assert isinstance(decls, str), "decls must be a string"
        assert isinstance(hti_flags, int), "hti_flags must be an int"
        c_decls = decls.encode("utf-8")
        c_til = None
        ida_dll = ctypes.CDLL("ida")
        ida_dll.parse_decls.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_void_p,
            ctypes.c_int,
        ]
        ida_dll.parse_decls.restype = ctypes.c_int

        messages: list[str] = []

        @ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_char_p, ctypes.c_char_p)
        def magic_printer(fmt: bytes, arg1: bytes):
            if fmt.count(b"%") == 1 and b"%s" in fmt:
                formatted = fmt.replace(b"%s", arg1)
                messages.append(formatted.decode("utf-8"))
                return len(formatted) + 1
            else:
                messages.append(f"unsupported magic_printer fmt: {repr(fmt)}")
                return 0

        errors = ida_dll.parse_decls(c_til, c_decls, magic_printer, hti_flags)
    else:
        errors = ida_typeinf.parse_decls(None, decls, False, hti_flags)
        messages = []
    return errors, messages


def get_stack_frame_variables_internal(
    fn_addr: int, raise_error: bool
) -> list[StackFrameVariable]:
    from .sync import ida_major

    if ida_major < 9:
        return []

    func = idaapi.get_func(fn_addr)
    if not func:
        if raise_error:
            raise IDAError(f"No function found at address {fn_addr}")
        return []

    tif = ida_typeinf.tinfo_t()
    if not tif.get_type_by_tid(func.frame) or not tif.is_udt():
        return []

    members: list[StackFrameVariable] = []
    udt = ida_typeinf.udt_type_data_t()
    tif.get_udt_details(udt)
    for udm in udt:
        if not udm.is_gap():
            name = udm.name
            offset = udm.offset // 8
            size = udm.size // 8
            type = str(udm.type)
            members.append(
                StackFrameVariable(
                    name=name, offset=hex(offset), size=hex(size), type=type
                )
            )
    return members


_STRING_OR_SPACES_RE = re.compile(
    r'"(?:[^"\\]|\\.)*"'  # double-quoted string
    r"|'(?:[^'\\]|\\.)*'"  # single-quoted string / char
    r"|[ \t]{2,}"  # run of 2+ whitespace (outside strings)
)


def compact_whitespace(line: str) -> str:
    """Collapse runs of 2+ spaces/tabs to a single space, preserving string literals."""
    stripped = line.lstrip(" \t")
    if not stripped:
        return line
    lead = line[: len(line) - len(stripped)]

    def _repl(m: re.Match) -> str:
        s = m.group()
        if s[0] in ('"', "'"):
            return s  # preserve string content
        return " "

    return lead + _STRING_OR_SPACES_RE.sub(_repl, stripped)


def decompile_checked(addr: int):
    """Decompile a function and raise IDAError on failure (uses cache)"""
    if not ida_hexrays.init_hexrays_plugin():
        raise IDAError("Hex-Rays decompiler is not available")
    hf = ida_hexrays.hexrays_failure_t()
    cfunc = ida_hexrays.decompile(addr, hf)
    if not cfunc:
        if hf.code == ida_hexrays.MERR_LICENSE:
            raise IDAError(
                "Decompiler license is not available. Use `disassemble_function` to get the assembly code instead."
            )

        message = f"Decompilation failed at {hex(addr)}"
        if hf.str:
            message += f": {hf.str}"
        if hf.errea != idaapi.BADADDR:
            message += f" (address: {hex(hf.errea)})"
        raise IDAError(message)
    return cfunc


def decompile_function_with_cfunc(
    ea: int, include_addresses: bool = True
) -> tuple[str | None, Any | None, str | None]:
    """Safely decompile a function. Returns (code, cfunc, error) from one decompile_checked call."""
    import ida_lines
    import ida_kernwin

    try:
        cfunc = decompile_checked(ea)
        sv = cfunc.get_pseudocode()
        lines = []
        head_item = item = tail_item = None
        if include_addresses:
            head_item = ida_hexrays.ctree_item_t()
            item = ida_hexrays.ctree_item_t()
            tail_item = ida_hexrays.ctree_item_t()
        for sl in sv:
            sl: ida_kernwin.simpleline_t
            line_ea = None
            if include_addresses and cfunc.get_line_item(
                sl.line, 0, False, head_item, item, tail_item
            ):
                dstr: str | None = item.dstr()
                if dstr:
                    ds = dstr.split(": ")
                    if len(ds) == 2:
                        try:
                            line_ea = int(ds[0], 16)
                        except ValueError:
                            pass
            text = compact_whitespace(ida_lines.tag_remove(sl.line))
            if line_ea is not None:
                lines.append(f"{text} /*{line_ea:#x}*/")
            else:
                lines.append(text)
        return "\n".join(lines), cfunc, None
    except IDAError as e:
        return None, None, str(e)
    except Exception as e:
        return None, None, f"Decompilation failed at {hex(ea)}: {e}"


def decompile_function_safe(
    ea: int, include_addresses: bool = True
) -> tuple[str | None, str | None]:
    """Safely decompile a function. Returns (code, error); exactly one is non-None."""
    code, _cfunc, err = decompile_function_with_cfunc(
        ea, include_addresses=include_addresses
    )
    return code, err


def get_assembly_lines(ea: int) -> str:
    """Get assembly lines for a function in compact string format"""
    func = idaapi.get_func(ea)
    if not func:
        return ""

    func_name: str = ida_funcs.get_func_name(func.start_ea) or "<unnamed>"

    # Get segment from first instruction
    first_seg = idaapi.getseg(func.start_ea)
    segment_name = idaapi.get_segm_name(first_seg) if first_seg else "UNKNOWN"

    # Build compact string format
    lines = [f"{func_name} ({segment_name} @ {hex(func.start_ea)}):"]

    for item_ea in idautils.FuncItems(func.start_ea):
        mnem = idc.print_insn_mnem(item_ea) or ""
        ops = []
        for n in range(8):
            if idc.get_operand_type(item_ea, n) == idaapi.o_void:
                break
            ops.append(idc.print_operand(item_ea, n) or "")
        instruction = f"{mnem} {', '.join(ops)}".rstrip()
        lines.append(f"{item_ea:x}  {instruction}")

    return "\n".join(lines)


def get_all_xrefs(ea: int) -> dict:
    """Get all xrefs to and from an address"""
    return {
        "to": [
            {"addr": hex(x.frm), "type": "code" if x.iscode else "data"}
            for x in idautils.XrefsTo(ea, 0)
        ],
        "from": [
            {"addr": hex(x.to), "type": "code" if x.iscode else "data"}
            for x in idautils.XrefsFrom(ea, 0)
        ],
    }


def get_all_comments(ea: int) -> dict:
    """Get all comments for an address"""
    func = idaapi.get_func(ea)
    if not func:
        return {}

    comments = {}
    for item_ea in idautils.FuncItems(func.start_ea):
        cmt = idaapi.get_cmt(item_ea, False)
        if cmt:
            comments[hex(item_ea)] = {"regular": cmt}
        cmt = idaapi.get_cmt(item_ea, True)
        if cmt:
            if hex(item_ea) not in comments:
                comments[hex(item_ea)] = {}
            comments[hex(item_ea)]["repeatable"] = cmt
    return comments


def get_callees(addr: str) -> list[dict]:
    """Get callees for a single function address"""
    try:
        func_start = parse_address(addr)
        func = idaapi.get_func(func_start)
        if not func:
            return []
        func_end = idc.find_func_end(func_start)
        callees: list[dict[str, str]] = []
        current_ea = func_start
        insn = idaapi.insn_t()
        while current_ea < func_end:
            if (
                idaapi.decode_insn(insn, current_ea) > 0
                and insn.itype in [idaapi.NN_call, idaapi.NN_callfi, idaapi.NN_callni]
            ):
                target = idc.get_operand_value(current_ea, 0)
                target_type = idc.get_operand_type(current_ea, 0)
                if target_type in [idaapi.o_mem, idaapi.o_near, idaapi.o_far]:
                    func_type = (
                        "internal"
                        if idaapi.get_func(target) is not None
                        else "external"
                    )
                    func_name = idc.get_name(target)
                    if func_name is not None:
                        callees.append(
                            {
                                "addr": hex(target),
                                "name": func_name,
                                "type": func_type,
                            }
                        )
            current_ea = idc.next_head(current_ea, func_end)

        unique_callee_tuples = {tuple(callee.items()) for callee in callees}
        unique_callees = [dict(callee) for callee in unique_callee_tuples]
        return unique_callees
    except Exception:
        return []


def get_callers(addr: str, limit: int = 50) -> list[Function]:
    """Get callers for a single function address"""
    try:
        callers = {}
        iterations = 0
        max_iterations = limit * 100
        insn = idaapi.insn_t()
        for caller_addr in idautils.CodeRefsTo(parse_address(addr), 0):
            iterations += 1
            if len(callers) >= limit or iterations >= max_iterations:
                break
            func = get_function(caller_addr, raise_error=False)
            if not func:
                continue
            if (
                idaapi.decode_insn(insn, caller_addr) <= 0
                or insn.itype not in [
                    idaapi.NN_call,
                    idaapi.NN_callfi,
                    idaapi.NN_callni,
                ]
            ):
                continue
            callers[func["addr"]] = func

        return list(callers.values())
    except Exception:
        return []


def get_xrefs_from_internal(ea: int) -> list[Xref]:
    """Get all xrefs from an address"""
    xrefs = []
    for xref in idautils.XrefsFrom(ea, 0):
        xrefs.append(
            Xref(
                addr=hex(xref.to),
                type="code" if xref.iscode else "data",
                fn=get_function(xref.to, raise_error=False),
            )
        )
    return xrefs


def extract_function_strings(ea: int) -> list[String]:
    """Extract string references from a function"""
    func = idaapi.get_func(ea)
    if not func:
        return []

    strings = []
    seen_targets: dict[int, String | None] = {}
    for item_ea in idautils.FuncItems(func.start_ea):
        for xref in idautils.XrefsFrom(item_ea, 0):
            if xref.iscode:
                continue
            target_ea = xref.to
            if target_ea in seen_targets:
                cached = seen_targets[target_ea]
                if cached is not None:
                    strings.append(cached.copy())
                continue
            # Check if target is a string
            str_type = ida_nalt.get_str_type(target_ea)
            if str_type != ida_nalt.STRTYPE_C:
                seen_targets[target_ea] = None
                continue
            entry: String | None = None
            try:
                str_content = idc.get_strlit_contents(target_ea)
                if str_content:
                    entry = String(
                        addr=hex(target_ea),
                        length=len(str_content),
                        string=str_content.decode("utf-8", errors="replace"),
                    )
            except Exception:
                entry = None
            seen_targets[target_ea] = entry
            if entry is not None:
                strings.append(entry.copy())
    return strings


def extract_function_constants(ea: int) -> list[dict]:
    """Extract immediate constants from a function"""
    func = idaapi.get_func(ea)
    if not func:
        return []

    constants = []
    insn = idaapi.insn_t()
    for item_ea in idautils.FuncItems(func.start_ea):
        if idaapi.decode_insn(insn, item_ea) > 0:
            for op in insn.ops:
                if op.type == idaapi.o_imm:
                    constants.append(
                        {
                            "addr": hex(item_ea),
                            "value": hex(op.value),
                            "decimal": op.value,
                        }
                    )
    return constants


def scan_function_body(
    ea: int,
    *,
    func: Any = None,
    include_strings: bool = False,
    include_constants: bool = False,
    include_callees: bool = False,
    include_comments: bool = False,
    include_assembly: bool = False,
    include_globals: bool = False,
    include_disasm_lines: bool = False,
    max_disasm_lines: int | None = None,
) -> dict[str, Any]:
    """Walk `idautils.FuncItems(func.start_ea)` once, extracting requested facets.

    Decodes each instruction at most once with `idaapi.decode_insn`, iterates
    `idautils.XrefsFrom` at most once per item, and deduplicates targets before
    calling `idaapi.get_func`, `idaapi.is_loaded`, or string lookups.
    """
    if func is None:
        func = idaapi.get_func(ea)
    if not func:
        return {
            "strings": [],
            "constants": [],
            "callees": [],
            "comments": {},
            "assembly": "" if include_assembly else None,
            "globals": set(),
            "disasm_lines": [],
            "disasm_truncated": False,
        }

    strings: list[String] = []
    constants: list[dict[str, Any]] = []
    callees: list[dict[str, str]] = []
    comments: dict[str, dict[str, str]] = {}
    global_refs: set[int] = set()
    disasm_lines: list[str] = []
    disasm_truncated = False

    asm_lines: list[str] | None = None
    asm_failed = False
    if include_assembly:
        try:
            func_name: str = ida_funcs.get_func_name(func.start_ea) or "<unnamed>"
            first_seg = idaapi.getseg(func.start_ea)
            segment_name = idaapi.get_segm_name(first_seg) if first_seg else "UNKNOWN"
            asm_lines = [f"{func_name} ({segment_name} @ {hex(func.start_ea)}):"]
        except Exception:
            asm_failed = True
            asm_lines = None

    need_decode = include_constants or include_callees
    need_xrefs = include_strings or include_globals
    has_other_facets = (
        need_decode or need_xrefs or include_comments or include_assembly
    )
    insn = idaapi.insn_t() if need_decode else None
    call_itypes = (idaapi.NN_call, idaapi.NN_callfi, idaapi.NN_callni)
    callee_op_types = (idaapi.o_mem, idaapi.o_near, idaapi.o_far)

    seen_string_targets: dict[int, String | None] = {}
    seen_callee_targets: set[int] = set()
    seen_global_targets: set[int] = set()

    for item_ea in idautils.FuncItems(func.start_ea):
        if include_disasm_lines and not disasm_truncated:
            if max_disasm_lines is not None and len(disasm_lines) >= max_disasm_lines:
                disasm_truncated = True
                if not has_other_facets:
                    break
            else:
                line = ida_lines.generate_disasm_line(item_ea, 0)
                instruction = ida_lines.tag_remove(line) if line else ""
                disasm_lines.append(f"{item_ea:x}  {compact_whitespace(instruction)}")

        if need_decode:
            decoded_len = idaapi.decode_insn(insn, item_ea)
            if decoded_len > 0:
                if include_constants:
                    for op in insn.ops:
                        if op.type == idaapi.o_imm:
                            constants.append(
                                {
                                    "addr": hex(item_ea),
                                    "value": hex(op.value),
                                    "decimal": op.value,
                                }
                            )
                if include_callees and insn.itype in call_itypes:
                    target_type = idc.get_operand_type(item_ea, 0)
                    if target_type in callee_op_types:
                        target = idc.get_operand_value(item_ea, 0)
                        if target not in seen_callee_targets:
                            seen_callee_targets.add(target)
                            callee_name = idc.get_name(target)
                            if callee_name is not None:
                                func_type = (
                                    "internal"
                                    if idaapi.get_func(target) is not None
                                    else "external"
                                )
                                callees.append(
                                    {
                                        "addr": hex(target),
                                        "name": callee_name,
                                        "type": func_type,
                                    }
                                )

        if need_xrefs:
            for xref in idautils.XrefsFrom(item_ea, 0):
                if xref.iscode:
                    continue
                target_ea = xref.to
                if include_strings:
                    if target_ea in seen_string_targets:
                        cached = seen_string_targets[target_ea]
                        if cached is not None:
                            strings.append(cached.copy())
                    else:
                        str_type = ida_nalt.get_str_type(target_ea)
                        if str_type != ida_nalt.STRTYPE_C:
                            seen_string_targets[target_ea] = None
                        else:
                            entry: String | None = None
                            try:
                                str_content = idc.get_strlit_contents(target_ea)
                                if str_content:
                                    entry = String(
                                        addr=hex(target_ea),
                                        length=len(str_content),
                                        string=str_content.decode(
                                            "utf-8", errors="replace"
                                        ),
                                    )
                            except Exception:
                                entry = None
                            seen_string_targets[target_ea] = entry
                            if entry is not None:
                                strings.append(entry.copy())

                if include_globals and target_ea not in seen_global_targets:
                    seen_global_targets.add(target_ea)
                    if (
                        idaapi.get_func(target_ea) is None
                        and idaapi.is_loaded(target_ea)
                    ):
                        global_refs.add(target_ea)

        if include_comments:
            cmt = idaapi.get_cmt(item_ea, False)
            if cmt:
                comments[hex(item_ea)] = {"regular": cmt}
            rcmt = idaapi.get_cmt(item_ea, True)
            if rcmt:
                comments.setdefault(hex(item_ea), {})["repeatable"] = rcmt

        if include_assembly and not asm_failed and asm_lines is not None:
            try:
                mnem = idc.print_insn_mnem(item_ea) or ""
                ops = []
                for n in range(8):
                    if idc.get_operand_type(item_ea, n) == idaapi.o_void:
                        break
                    ops.append(idc.print_operand(item_ea, n) or "")
                instruction = f"{mnem} {', '.join(ops)}".rstrip()
                asm_lines.append(f"{item_ea:x}  {instruction}")
            except Exception:
                asm_failed = True
                asm_lines = None

    assembly_out: str | None = None
    if include_assembly and not asm_failed and asm_lines is not None:
        assembly_out = "\n".join(asm_lines)

    return {
        "strings": strings,
        "constants": constants,
        "callees": callees,
        "comments": comments,
        "assembly": assembly_out,
        "globals": global_refs,
        "disasm_lines": disasm_lines,
        "disasm_truncated": disasm_truncated,
    }


# ============================================================================
# Large Output Handling
# ============================================================================


def handle_large_output(result: Any, line_threshold: int = 3000) -> Any:
    """
    Handle potentially large outputs by writing to temp file if needed.

    Args:
        result: The result object to check
        line_threshold: Number of lines above which to write to file (default: 3000)

    Returns:
        Either the original result or a dict with file path if written to file
    """
    try:
        serialized = json.dumps(result, indent=2)
        line_count = serialized.count("\n") + 1

        if line_count > line_threshold:
            fd, temp_path = tempfile.mkstemp(
                suffix=".json", prefix="ida_mcp_", text=True
            )
            try:
                with os.fdopen(fd, "w") as f:
                    f.write(serialized)

                return {
                    "type": "file_reference",
                    "path": temp_path,
                    "line_count": line_count,
                    "message": f"Output too large ({line_count} lines), written to file",
                }
            except Exception:
                os.close(fd)
                raise

        return result

    except Exception:
        return result
