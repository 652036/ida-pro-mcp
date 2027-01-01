import itertools
import json
import os
import shlex
import threading
from collections import OrderedDict
from typing import Any, Optional
from .zeromcp import (
    McpRpcRegistry,
    McpServer,
    McpToolError,
    McpHttpRequestHandler,
    ToolErrorResult,
    format_tool_content_summary,
    get_current_request_external_base_url,
)
from .zeromcp.mcp import (
    _LegacyDualPayload,
    _legacy_dual_payload_enabled,
    _normalize_external_base_url,
)

MCP_UNSAFE: set[str] = set()
MCP_EXTENSIONS: dict[str, set[str]] = {}  # group -> set of function names
MCP_SERVER = McpServer("ida-pro-mcp", extensions=MCP_EXTENSIONS)

# ============================================================================
# Output Size Limiting
# ============================================================================

def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
        return val if val >= 0 else default
    except ValueError:
        return default


OUTPUT_LIMIT_MAX_CHARS = 50000
OUTPUT_CACHE_MAX_SIZE = 100
OUTPUT_CACHE_MAX_BYTES = _env_int("IDA_MCP_OUTPUT_CACHE_MAX_BYTES", 32 * 1024 * 1024)
_output_cache: OrderedDict[str, Any] = OrderedDict()
_output_cache_sizes: dict[str, int] = {}
_output_cache_total_bytes: int = 0
_output_cache_lock = threading.Lock()
_DOWNLOAD_BASE_URL_DEFAULT = "http://127.0.0.1:13337"


def configured_download_base_url() -> Optional[str]:
    """The public base URL the operator configured (#383), None if unset.

    The other IDA_MCP_* knobs (idalib_supervisor._env_float/_env_int,
    zeromcp._parse_bool_env) already treat a blank value as unset; so does the
    download base url here, otherwise a blank IDA_MCP_URL degrades the
    truncated-output hint to a bare "/output/<id>.json" path.
    """
    return os.environ.get("IDA_MCP_URL", "").strip() or None


_download_base_url: str = configured_download_base_url() or _DOWNLOAD_BASE_URL_DEFAULT


def set_download_base_url(url: str) -> None:
    global _download_base_url
    _download_base_url = url.rstrip("/")


def get_download_base_url() -> str:
    return get_current_request_external_base_url() or _download_base_url


def get_current_transport_session_id() -> str | None:
    return MCP_SERVER.get_current_transport_session_id()


def _generate_output_id() -> str:
    import uuid

    return str(uuid.uuid4())


OUTPUT_LIMIT_PREVIEW_ITEMS = 10
OUTPUT_LIMIT_PREVIEW_STR_LEN = 4000
OUTPUT_LIMIT_PREVIEW_DICT_ENTRIES = 100
OUTPUT_LIMIT_PREVIEW_MAX_CHARS = 40000


def _truncate_value_with_limits(
    value: Any,
    depth: int,
    string_limit: int,
    item_limit: int,
    dict_limit: int | None = None,
) -> Any:
    if isinstance(value, str) and len(value) > string_limit:
        if string_limit == 0:
            return ""
        return value[:string_limit] + f"... [{len(value)} chars total]"

    if isinstance(value, list):
        # IMPORTANT: Do not inject sentinel objects like {"_truncated": "..."} into lists.
        # Many tool schemas constrain list item shapes (additionalProperties: false),
        # so sentinels can break structured output validation. Truncation is reported
        # via _meta.ida_mcp and the download_hint content.
        return [
            _truncate_value_with_limits(
                item, depth + 1, string_limit, item_limit, dict_limit
            )
            for item in value[:item_limit]
        ]

    if isinstance(value, dict):
        # IMPORTANT: Do not inject sentinel keys like "_truncated" into dicts.
        # Preserve fixed-shape TypedDict schemas (additionalProperties: false)
        # while bounding arbitrarily wide maps across truncation tiers.
        if dict_limit == 0:
            return {}
        items = (
            itertools.islice(value.items(), dict_limit)
            if dict_limit is not None and len(value) > dict_limit
            else value.items()
        )
        return {
            k: _truncate_value_with_limits(
                v, depth + 1, string_limit, item_limit, dict_limit
            )
            for k, v in items
        }

    return value


def _truncate_value_with_serialized(value: Any, depth: int = 0) -> tuple[Any, str]:
    """Build a schema-preserving preview and return it with its serialized JSON.

    Uses a fast-path check on the loosest tier followed by binary search over
    the remaining tiers, guaranteeing at most 3 JSON serialization checks
    before the guaranteed fallback tier.
    """
    limits = (
        (
            OUTPUT_LIMIT_PREVIEW_STR_LEN,
            OUTPUT_LIMIT_PREVIEW_ITEMS,
            OUTPUT_LIMIT_PREVIEW_DICT_ENTRIES,
        ),
        (1000, 5, 50),
        (300, 2, 20),
        (50, 1, 10),
        (0, 0, 0),
    )
    first = _truncate_value_with_limits(
        value, depth, limits[0][0], limits[0][1], limits[0][2]
    )
    first_serialized = json.dumps(first)
    if len(first_serialized) <= OUTPUT_LIMIT_PREVIEW_MAX_CHARS:
        return first, first_serialized

    lo = 1
    hi = len(limits) - 2  # Exclude (0, 0, 0) guaranteed fallback
    best: tuple[Any, str] | None = None
    while lo <= hi:
        mid = (lo + hi) // 2
        candidate = _truncate_value_with_limits(
            value, depth, limits[mid][0], limits[mid][1], limits[mid][2]
        )
        candidate_serialized = json.dumps(candidate)
        if len(candidate_serialized) <= OUTPUT_LIMIT_PREVIEW_MAX_CHARS:
            best = (candidate, candidate_serialized)
            hi = mid - 1
        else:
            lo = mid + 1

    if best is not None:
        return best
    fallback = _truncate_value_with_limits(value, depth, 0, 0, 0)
    return fallback, json.dumps(fallback)


def _truncate_value(value: Any, depth: int = 0) -> Any:
    """Build a schema-preserving preview bounded across the whole value."""
    return _truncate_value_with_serialized(value, depth)[0]


def _build_download_meta(output_id: str, total_chars: int) -> dict:
    base_url = (
        _normalize_external_base_url(get_download_base_url())
        or _DOWNLOAD_BASE_URL_DEFAULT
    )
    output_path = f".ida-mcp/{output_id}.json"
    download_url = f"{base_url}/output/{output_id}.json"
    return {
        "output_truncated": True,
        "total_chars": total_chars,
        "output_id": output_id,
        "download_url": download_url,
        "download_hint": (
            f"Output truncated. Run: curl -o {shlex.quote(output_path)} "
            f"{shlex.quote(download_url)}"
        ),
    }


def get_cached_output(output_id: str) -> Optional[Any]:
    with _output_cache_lock:
        if output_id in _output_cache:
            _output_cache.move_to_end(output_id)
            return _output_cache[output_id]
        return None


def _cache_output(
    output_id: str, data: Any, *, serialized_bytes: int | None = None
) -> bool:
    global _output_cache_total_bytes
    if serialized_bytes is None:
        serialized_bytes = len(json.dumps(data, separators=(",", ":")).encode("utf-8"))

    max_bytes = OUTPUT_CACHE_MAX_BYTES
    if max_bytes > 0 and serialized_bytes > max_bytes:
        return False

    with _output_cache_lock:
        if output_id in _output_cache:
            _output_cache_total_bytes -= _output_cache_sizes.pop(output_id, 0)
            _output_cache.move_to_end(output_id)
        else:
            while _output_cache and (
                len(_output_cache) >= OUTPUT_CACHE_MAX_SIZE
                or (max_bytes > 0 and _output_cache_total_bytes + serialized_bytes > max_bytes)
            ):
                evicted_id, _ = _output_cache.popitem(last=False)
                _output_cache_total_bytes -= _output_cache_sizes.pop(evicted_id, 0)

        # Also evict if replacing an existing entry grew total bytes past ceiling
        while _output_cache and max_bytes > 0 and (
            _output_cache_total_bytes + serialized_bytes > max_bytes
        ):
            evicted_id, _ = _output_cache.popitem(last=False)
            _output_cache_total_bytes -= _output_cache_sizes.pop(evicted_id, 0)

        _output_cache[output_id] = data
        _output_cache_sizes[output_id] = serialized_bytes
        _output_cache_total_bytes += serialized_bytes
    return True


def _exceeds_json_char_limit(value: Any, limit: int) -> bool:
    """Return True if json.dumps(value) could exceed `limit` characters.

    Uses a conservative upper bound so small/medium payloads avoid calling
    json.dumps() just to measure length, while never missing an oversized payload.
    """
    remaining = limit

    def _consume(v: Any) -> bool:
        nonlocal remaining
        if v is None:
            remaining -= 4
        elif isinstance(v, bool):
            remaining -= 5
        elif isinstance(v, int):
            remaining -= len(str(v))
        elif isinstance(v, float):
            remaining -= 24
        elif isinstance(v, str):
            # Worst-case JSON escaping (ensure_ascii=True):
            # 6 chars per ASCII control char (\u0000), 12 chars per astral codepoint (\ud83d\ude00)
            per_char = 6 if v.isascii() else 12
            remaining -= len(v) * per_char + 2
        elif isinstance(v, list):
            remaining -= 2
            if remaining < 0:
                return True
            for item in v:
                remaining -= 2  # ", "
                if remaining < 0 or _consume(item):
                    return True
        elif isinstance(v, dict):
            remaining -= 2
            if remaining < 0:
                return True
            for k, val in v.items():
                if not isinstance(k, str):
                    return True
                per_char = 6 if k.isascii() else 12
                remaining -= len(k) * per_char + 6  # quotes + ": " + ", "
                if remaining < 0 or _consume(val):
                    return True
        else:
            return True
        return remaining < 0

    return _consume(value)


def _limit_text_only_response(response: dict) -> dict:
    content = response.get("content")
    if not isinstance(content, list) or not content:
        return response

    text_blocks = [
        block.get("text", "")
        for block in content
        if isinstance(block, dict)
        and block.get("type") == "text"
        and isinstance(block.get("text"), str)
    ]
    if not text_blocks:
        return response

    combined_text = (
        response.serialized_structured
        if isinstance(response, _LegacyDualPayload)
        and response.serialized_structured is not None
        else ("\n".join(text_blocks) if len(text_blocks) > 1 else text_blocks[0])
    )
    if len(combined_text) <= OUTPUT_LIMIT_MAX_CHARS:
        return response

    has_structured_payload = False
    raw_payload: Any = combined_text
    if isinstance(response, _LegacyDualPayload) and response.has_raw_result:
        raw_payload = response.raw_result
        has_structured_payload = True
    else:
        try:
            raw_payload = json.loads(combined_text)
            has_structured_payload = True
        except Exception:
            raw_payload = combined_text

    output_id = _generate_output_id()
    cached = _cache_output(
        output_id,
        raw_payload,
        serialized_bytes=len(combined_text.encode("utf-8")),
    )
    download_meta = _build_download_meta(output_id, len(combined_text))
    if not cached:
        download_meta["cached"] = False

    if has_structured_payload:
        _, preview_text = _truncate_value_with_serialized(raw_payload)
    else:
        suffix = f"... [{len(combined_text)} chars total]"
        keep = max(0, OUTPUT_LIMIT_PREVIEW_MAX_CHARS - len(suffix))
        preview_text = combined_text[:keep] + suffix

    return {
        "content": [
            {"type": "text", "text": preview_text},
            {"type": "text", "text": download_meta["download_hint"]},
        ],
        "isError": False,
        "_meta": {"ida_mcp": download_meta},
    }


def _limit_output_response(response: dict) -> dict:
    if response.get("isError"):
        return response

    structured = response.get("structuredContent")
    if structured is None:
        return _limit_text_only_response(response)

    if isinstance(response, _LegacyDualPayload):
        if response.serialized_structured is not None:
            serialized = response.serialized_structured
        else:
            if not _exceeds_json_char_limit(structured, OUTPUT_LIMIT_MAX_CHARS):
                return response
            serialized = json.dumps(structured)
    else:
        serialized = json.dumps(structured)

    if len(serialized) <= OUTPUT_LIMIT_MAX_CHARS:
        return response

    output_id = _generate_output_id()
    cached = _cache_output(
        output_id,
        structured,
        serialized_bytes=len(serialized.encode("utf-8")),
    )

    preview, preview_serialized = _truncate_value_with_serialized(structured)
    download_meta = _build_download_meta(output_id, len(serialized))
    if not cached:
        download_meta["cached"] = False

    summary_text = (
        preview_serialized
        if _legacy_dual_payload_enabled()
        else format_tool_content_summary(preview, truncated=True)
    )
    content = [{
        "type": "text",
        "text": summary_text,
    }, {
        "type": "text",
        "text": download_meta["download_hint"],
    }]

    return {
        "structuredContent": preview,
        "content": content,
        "isError": False,
        "_meta": {"ida_mcp": download_meta},
    }


def _install_tools_call_patch() -> None:
    original = MCP_SERVER.registry.methods["tools/call"]

    def patched(
        name: str, arguments: Optional[dict] = None, _meta: Optional[dict] = None
    ) -> dict:
        response = original(name, arguments, _meta)
        return _limit_output_response(response)

    MCP_SERVER.registry.methods["tools/call"] = patched


# Install the output limiting patch
_install_tools_call_patch()


# ============================================================================
# Decorators
# ============================================================================


def tool(func):
    return MCP_SERVER.tool(func)


def resource(uri):
    return MCP_SERVER.resource(uri)


def unsafe(func):
    MCP_UNSAFE.add(func.__name__)
    return func


def ext(group: str):
    """Mark a tool as belonging to an extension group.

    Tools in extension groups are hidden by default. Enable via ?ext=group query param.
    Example: @ext("dbg") marks debugger tools that require ?ext=dbg to be visible.
    """

    def decorator(func):
        if group not in MCP_EXTENSIONS:
            MCP_EXTENSIONS[group] = set()
        MCP_EXTENSIONS[group].add(func.__name__)
        return func

    return decorator


__all__ = [
    "McpRpcRegistry",
    "McpServer",
    "McpToolError",
    "McpHttpRequestHandler",
    "ToolErrorResult",
    "MCP_SERVER",
    "MCP_UNSAFE",
    "MCP_EXTENSIONS",
    "tool",
    "unsafe",
    "ext",
    "resource",
    "get_cached_output",
    "set_download_base_url",
    "get_download_base_url",
    "get_current_transport_session_id",
]
