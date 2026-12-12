# NOTE: Vendored from zeromcp 1.3.0

from .mcp import (
    EXTERNAL_BASE_HEADER,
    McpRpcRegistry,
    McpToolError,
    McpServer,
    McpHttpRequestHandler,
    ToolErrorResult,
    build_tool_call_envelope,
    format_tool_content_summary,
    get_current_request_external_base_url,
    set_current_request_external_base_url,
    supports_structured_content,
)

__all__ = [
    "EXTERNAL_BASE_HEADER",
    "McpRpcRegistry",
    "McpToolError",
    "McpServer",
    "McpHttpRequestHandler",
    "ToolErrorResult",
    "build_tool_call_envelope",
    "format_tool_content_summary",
    "get_current_request_external_base_url",
    "set_current_request_external_base_url",
    "supports_structured_content",
]
