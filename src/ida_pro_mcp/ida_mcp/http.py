import hmac
import html
import json
import logging
import re
import secrets
import sys
import threading
import ida_netnode
from urllib.parse import urlparse, parse_qs
from typing import TypeVar, cast
from http.server import HTTPServer

from .profile import dump_profile, parse_profile
from .sync import idasync
from .rpc import (
    McpRpcRegistry,
    McpHttpRequestHandler,
    MCP_SERVER,
    MCP_UNSAFE,
    get_cached_output,
)
from .zeromcp.mcp import (
    _derive_external_base_url,
    _host_header_allowed_for_bind,
)


logger = logging.getLogger(__name__)

T = TypeVar("T")


@idasync
def config_json_get(key: str, default: T) -> T:
    node = ida_netnode.netnode(f"$ ida_mcp.{key}")
    json_blob: bytes | None = node.getblob(0, "C")
    if json_blob is None:
        return default
    try:
        return json.loads(json_blob)
    except Exception as e:
        logger.warning(
            "Invalid JSON stored in netnode %r: %r from netnode: %s",
            key,
            json_blob,
            e,
        )
        return default


@idasync
def config_json_set(key: str, value) -> bool:
    node = ida_netnode.netnode(f"$ ida_mcp.{key}", 0, True)
    json_blob = json.dumps(value).encode("utf-8")
    res = node.setblob(json_blob, 0, "C")
    return True if res is None else bool(res)


def handle_enabled_tools(registry: McpRpcRegistry, config_key: str):
    """Changed to registry to enable configured tools, returns original tools."""
    original_tools = registry.methods.copy()
    if _TOOL_CEILING is not None:
        original_tools = {
            name: func
            for name, func in original_tools.items()
            if name in _TOOL_CEILING
        }
    enabled_tools = config_json_get(
        config_key, {name: True for name in original_tools.keys()}
    )
    if not isinstance(enabled_tools, dict):
        enabled_tools = {name: True for name in original_tools.keys()}
    original_enabled_tools = enabled_tools.copy()
    new_tools = [name for name in original_tools if name not in enabled_tools]

    removed_tools = [name for name in enabled_tools if name not in original_tools]
    if removed_tools:
        for name in removed_tools:
            enabled_tools.pop(name)

    if new_tools:
        enabled_tools.update({name: True for name in new_tools})

    if enabled_tools != original_enabled_tools:
        config_json_set(config_key, enabled_tools)

    registry.methods = {
        name: func for name, func in original_tools.items() if enabled_tools.get(name)
    }
    return original_tools


DEFAULT_CORS_POLICY = "local"
VALID_CORS_POLICIES = ("unrestricted", "local", "direct")
_TOOL_CEILING: frozenset[str] | None = None


def get_cors_policy(port: int) -> str:
    """Retrieve the current CORS policy from configuration."""
    match config_json_get("cors_policy", DEFAULT_CORS_POLICY):
        case "unrestricted":
            return "*"
        case "local":
            return "127.0.0.1 localhost"
        case "direct":
            return f"http://127.0.0.1:{port} http://localhost:{port}"
        case _:
            return f"http://127.0.0.1:{port} http://localhost:{port}"


ORIGINAL_TOOLS = handle_enabled_tools(MCP_SERVER.tools, "enabled_tools")


def _get_available_tools() -> dict:
    """Return tools permitted by the startup ceiling."""
    if _TOOL_CEILING is None:
        return ORIGINAL_TOOLS
    return {
        name: func for name, func in ORIGINAL_TOOLS.items() if name in _TOOL_CEILING
    }


def restrict_available_tools(allowed_names: set[str] | frozenset[str]) -> dict:
    """Permanently narrow the allowed tool ceiling for this server process."""
    global ORIGINAL_TOOLS, _TOOL_CEILING
    allowed = frozenset(allowed_names)
    if _TOOL_CEILING is not None:
        allowed = _TOOL_CEILING & allowed
    _TOOL_CEILING = allowed
    ORIGINAL_TOOLS = {
        name: func for name, func in ORIGINAL_TOOLS.items() if name in allowed
    }
    return ORIGINAL_TOOLS


def sync_tool_ceiling(registry: McpRpcRegistry) -> dict:
    """Lock the HTTP config tool ceiling to the currently permitted registry methods."""
    global ORIGINAL_TOOLS, _TOOL_CEILING
    current_methods = registry.methods.copy()
    if _TOOL_CEILING is not None:
        allowed = _TOOL_CEILING & frozenset(current_methods.keys())
    else:
        allowed = frozenset(current_methods.keys())
    _TOOL_CEILING = allowed
    ORIGINAL_TOOLS = {
        name: func for name, func in current_methods.items() if name in allowed
    }
    return ORIGINAL_TOOLS


_csrf_token_lock = threading.Lock()


def _get_csrf_token(mcp_server) -> str:
    """Return (or lazily generate) the per-server cryptographic CSRF token."""
    token = getattr(mcp_server, "_csrf_token", None)
    if isinstance(token, str) and token:
        return token
    with _csrf_token_lock:
        token = getattr(mcp_server, "_csrf_token", None)
        if not isinstance(token, str) or not token:
            token = secrets.token_urlsafe(32)
            setattr(mcp_server, "_csrf_token", token)
        return token


def _normalize_origin_tuple(url: str) -> tuple[str, str, int] | None:
    """Return canonical (scheme, host_lower, port) for an HTTP(S) origin URL."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return None
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    return (scheme, parsed.hostname.lower(), port)

_cors_policy_lock = threading.Lock()
_cached_cors_policy: str | None = None
_cors_policy_generation: int = 0
_cors_idb_hook = None
_cors_idp_hook = None


def invalidate_cors_policy_cache() -> None:
    """Drop cached CORS policy (call whenever the active IDB changes or closes)."""
    global _cached_cors_policy, _cors_policy_generation
    with _cors_policy_lock:
        _cors_policy_generation += 1
        _cached_cors_policy = None
        MCP_SERVER.cors_allowed_origins = MCP_SERVER.cors_localhost
        MCP_SERVER._cors_policy_gen = None


def refresh_cors_policy_on_main_thread() -> None:
    """Refresh and publish active IDB's CORS policy while already on IDA main thread."""
    read_fn = getattr(config_json_get, "__wrapped__", config_json_get)
    policy = read_fn("cors_policy", DEFAULT_CORS_POLICY)
    _publish_cors_policy(MCP_SERVER, policy)


def _install_cors_idb_hook() -> None:
    """Install IDB/IDP lifecycle hooks so open/close/switch updates CORS cache."""
    global _cors_idb_hook, _cors_idp_hook
    try:
        import ida_idp
    except Exception:
        return

    if _cors_idb_hook is None and hasattr(ida_idp, "IDB_Hooks"):
        class _CorsIdbHook(ida_idp.IDB_Hooks):
            def closebase(self, *args):
                invalidate_cors_policy_cache()
                utils_mod = sys.modules.get(f"{__package__}.utils")
                if utils_mod is not None and hasattr(
                    utils_mod, "invalidate_file_hash_cache"
                ):
                    utils_mod.invalidate_file_hash_cache()
                return 0

        idb_hook = _CorsIdbHook()
        if idb_hook.hook():
            _cors_idb_hook = idb_hook

    if _cors_idp_hook is None and hasattr(ida_idp, "IDP_Hooks"):
        class _CorsIdpHook(ida_idp.IDP_Hooks):
            def ev_newfile(self, *args):
                refresh_cors_policy_on_main_thread()
                return 0

            def ev_oldfile(self, *args):
                refresh_cors_policy_on_main_thread()
                return 0

        idp_hook = _CorsIdpHook()
        if idp_hook.hook():
            _cors_idp_hook = idp_hook


_install_cors_idb_hook()


def _apply_cors_policy_to_server(mcp_server, policy: str) -> None:
    match policy:
        case "unrestricted":
            mcp_server.cors_allowed_origins = "*"
        case "local":
            mcp_server.cors_allowed_origins = mcp_server.cors_localhost
        case "direct":
            mcp_server.cors_allowed_origins = None
        case _:
            mcp_server.cors_allowed_origins = None


def _publish_cors_policy(mcp_server, cors_policy: str) -> None:
    """Atomically cache and publish a newly configured CORS policy."""
    global _cached_cors_policy, _cors_policy_generation
    with _cors_policy_lock:
        _cors_policy_generation += 1
        _cached_cors_policy = cors_policy
        _apply_cors_policy_to_server(mcp_server, cors_policy)
        mcp_server._cors_policy_gen = _cors_policy_generation


@idasync
def _save_and_publish_cors_policy(mcp_server, cors_policy: str) -> bool:
    """Persist CORS policy to active IDB and publish on success on IDA main thread."""
    save_fn = getattr(config_json_set, "__wrapped__", config_json_set)
    if save_fn("cors_policy", cors_policy) is False:
        return False
    _publish_cors_policy(mcp_server, cors_policy)
    return True


def _sync_cors_policy(mcp_server, refresh: bool = False) -> None:
    """Ensure mcp_server reflects the active IDB's CORS policy without racing updates."""
    global _cached_cors_policy, _cors_policy_generation
    for _ in range(8):
        with _cors_policy_lock:
            if not refresh and _cached_cors_policy is not None:
                if (
                    getattr(mcp_server, "_cors_policy_gen", None)
                    != _cors_policy_generation
                ):
                    _apply_cors_policy_to_server(mcp_server, _cached_cors_policy)
                    mcp_server._cors_policy_gen = _cors_policy_generation
                return
            gen = _cors_policy_generation

        fetched = config_json_get("cors_policy", DEFAULT_CORS_POLICY)
        with _cors_policy_lock:
            if _cors_policy_generation == gen:
                _cached_cors_policy = fetched
                _cors_policy_generation += 1
                _apply_cors_policy_to_server(mcp_server, fetched)
                mcp_server._cors_policy_gen = _cors_policy_generation
                return
            if _cached_cors_policy is not None:
                _apply_cors_policy_to_server(mcp_server, _cached_cors_policy)
                mcp_server._cors_policy_gen = _cors_policy_generation
                return
            # Another IDB transition invalidated the cache mid-read; retry with current gen.

    raise RuntimeError("Failed to load current CORS policy across concurrent IDB switches")


class IdaMcpHttpRequestHandler(McpHttpRequestHandler):
    def _check_api_request(self) -> bool:
        if self.headers.get("Origin") and (
            _cached_cors_policy is None
            or getattr(self.mcp_server, "_cors_policy_gen", None)
            != _cors_policy_generation
        ):
            from .mainthread import get_pump

            if _cached_cors_policy is None and get_pump().busy_status() is not None:
                self.send_error(503, "Database busy; retry once IDB open completes")
                return False
            try:
                self.update_cors_policy()
            except Exception:
                self.send_error(503, "Database busy; retry once IDB open completes")
                return False
        return super()._check_api_request()

    def update_cors_policy(self, refresh: bool = False):
        _sync_cors_policy(self.mcp_server, refresh=refresh)

    def do_POST(self):
        """Handles POST requests."""
        if urlparse(self.path).path == "/config":
            if not self._check_origin():
                return
            self._handle_config_post()
        else:
            super().do_POST()

    def do_GET(self):
        """Handles GET requests."""
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/config.html":
            if not self._check_host():
                return
            self._handle_config_get()
            return

        if path == "/profile.txt":
            if not self._check_host():
                return
            self._handle_profile_export()
            return

        # Handle output download requests
        output_match = re.match(r"^/output/([a-f0-9-]+)\.(\w+)$", path)
        if output_match:
            if not self._check_api_request():
                return
            self._handle_output_download(output_match.group(1), output_match.group(2))
            return

        super().do_GET()

    def _handle_profile_export(self):
        """Return the currently enabled tools as a profile file."""
        enabled = sorted(self.mcp_server.tools.methods.keys())
        body = dump_profile(
            enabled,
            header="ida-pro-mcp profile exported from /config.html",
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header(
            "Content-Disposition", 'attachment; filename="ida-mcp-profile.txt"'
        )
        self.end_headers()
        self.wfile.write(body)

    def _handle_output_download(self, output_id: str, extension: str):
        """Handle download of cached output data."""
        data = get_cached_output(output_id)
        if data is None:
            self.send_error(404, "Output not found or expired")
            return

        if extension == "json":
            content = json.dumps(data, indent=2)
        elif isinstance(data, dict) and "code" in data:
            content = str(data["code"])
        elif isinstance(data, list) and data and isinstance(data[0], dict):
            content = "\n\n".join(
                str(item.get("code", item.get("asm", item.get("lines", ""))))
                for item in data
            )
        else:
            content = json.dumps(data, indent=2)

        body = content.encode("utf-8")
        self.send_response(200)
        content_type = "application/json" if extension == "json" else "text/plain"
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header(
            "Content-Disposition", f'attachment; filename="{output_id}.{extension}"'
        )
        self.end_headers()
        self.wfile.write(body)

    @property
    def server_port(self) -> int:
        return cast(HTTPServer, self.server).server_port

    def _expected_config_origins(self) -> set[tuple[str, str, int]]:
        """Return exact (scheme, host, port) origins matching this request target."""
        expected: set[tuple[str, str, int]] = set()
        host_header = (self.headers.get("Host") or "").strip()
        if host_header:
            for scheme in ("http", "https"):
                norm = _normalize_origin_tuple(f"{scheme}://{host_header}")
                if norm is not None:
                    expected.add(norm)
        client_host = (
            self.client_address[0]
            if getattr(self, "client_address", None)
            else None
        )
        server_addr = getattr(self.server, "server_address", None)
        bound_host = server_addr[0] if server_addr else None
        bound_port = server_addr[1] if server_addr and len(server_addr) > 1 else None
        derived = _derive_external_base_url(
            self.headers,
            bound_host=bound_host,
            bound_port=bound_port,
            client_host=client_host,
        )
        if derived:
            norm = _normalize_origin_tuple(derived)
            if norm is not None:
                expected.add(norm)
        return expected

    def _check_origin(self) -> bool:
        """Validate Host and exact same-origin headers for POST /config."""
        host_values = self.headers.get_all("Host", [])
        host_required = self.request_version not in ("HTTP/0.9", "HTTP/1.0")
        if len(host_values) > 1 or (host_required and not host_values):
            self.send_error(400, "Invalid Host")
            return False

        bound_host = self.server.server_address[0]
        if host_values and not _host_header_allowed_for_bind(bound_host, host_values[0]):
            self.send_error(403, "Invalid Host")
            return False

        expected_origins = self._expected_config_origins()
        origin_values = self.headers.get_all("Origin", [])
        if len(origin_values) > 1:
            self.send_error(403, "Invalid Origin")
            return False
        origin = (origin_values[0] if origin_values else "").strip()
        if origin:
            origin_tuple = _normalize_origin_tuple(origin)
            if origin_tuple is None or origin_tuple not in expected_origins:
                self.send_error(403, "Invalid Origin")
                return False
            return True

        referer_values = self.headers.get_all("Referer", [])
        if len(referer_values) > 1:
            self.send_error(403, "Invalid Referer")
            return False
        referer = (referer_values[0] if referer_values else "").strip()
        if referer:
            referer_tuple = _normalize_origin_tuple(referer)
            if referer_tuple is None or referer_tuple not in expected_origins:
                self.send_error(403, "Invalid Referer")
                return False

        return True

    def _check_host(self) -> bool:
        """Validate Host header for config page access.

        Delegates to ``_check_api_request`` so the same rules apply as
        for MCP API calls: loopback-bound servers only accept loopback
        Host headers; non-loopback servers (0.0.0.0) accept any Host.
        """
        return self._check_api_request()

    def _send_html(self, status: int, text: str):
        """
        Prevents clickjacking by blocking iframes (X-Frame-Options for older
        browsers, frame-ancestors for modern ones). Other CSP directives
        provide defense-in-depth against content injection attacks.
        """
        body = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Frame-Options", "DENY")
        self.send_header(
            "Content-Security-Policy",
            "; ".join(
                [
                    "frame-ancestors 'none'",
                    "script-src 'self' 'unsafe-inline'",
                    "style-src 'self' 'unsafe-inline'",
                    "default-src 'self'",
                    "form-action 'self'",
                ]
            ),
        )
        self.end_headers()
        self.wfile.write(body)

    def _handle_config_get(self):
        """Sends the configuration page with checkboxes."""
        cors_policy = config_json_get("cors_policy", DEFAULT_CORS_POLICY)

        csrf_token = _get_csrf_token(self.mcp_server)
        available_tools = _get_available_tools()

        body = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>IDA Pro MCP Config</title>
  <style>
:root {
  color-scheme: light dark;
  --bg: #ffffff;
  --surface: #f8f9fa;
  --text: #1a1a1a;
  --muted: #525252;
  --border: #d0d7de;
  --accent: #0052cc;
  --btn-bg: #0052cc;
  --btn-hover: #003d99;
  --btn-text: #ffffff;
  --link: #0052cc;
  --link-visited: #5a32a3;
  --secondary-bg: #f0f2f5;
  --secondary-hover: #e2e6ea;
  --secondary-text: #1a1a1a;
  --secondary-border: #6e7781;
  --input-bg: #ffffff;
  --input-text: #1a1a1a;
  --input-border: #8c959f;
  --hover: #f5f5f5;
  --focus-ring: #0052cc;
  --unsafe-text: #8a3c00;
  --unsafe-bg: #fff4e5;
  --unsafe-border: #b25e09;
}

@media (prefers-color-scheme: dark) {
  :root {
    --bg: #1a1a1a;
    --surface: #222222;
    --text: #e0e0e0;
    --muted: #b3b3b3;
    --border: #444444;
    --accent: #4da6ff;
    --btn-bg: #4da6ff;
    --btn-hover: #7cc4ff;
    --btn-text: #1a1a1a;
    --link: #7cc4ff;
    --link-visited: #b8a4ff;
    --secondary-bg: #2a2a2a;
    --secondary-hover: #363636;
    --secondary-text: #e0e0e0;
    --secondary-border: #8c959f;
    --input-bg: #242424;
    --input-text: #e0e0e0;
    --input-border: #767676;
    --hover: #2a2a2a;
    --focus-ring: #7cc4ff;
    --unsafe-text: #ffd199;
    --unsafe-bg: #3d2600;
    --unsafe-border: #d9822b;
  }
}

* {
  box-sizing: border-box;
}

body {
  font-family: system-ui, -apple-system, sans-serif;
  background: var(--bg);
  color: var(--text);
  max-width: 800px;
  margin: 2rem auto;
  padding: 1rem;
  line-height: 1.5;
  overflow-wrap: break-word;
}

h1 {
  font-size: 1.5rem;
  margin-top: 0;
  margin-bottom: 1.25rem;
  border-bottom: 1px solid var(--border);
  padding-bottom: 0.5rem;
}

h2 {
  font-size: 1.1rem;
  margin-top: 1.75rem;
  margin-bottom: 0.5rem;
}

a {
  color: var(--link);
  text-underline-offset: 2px;
}

a:visited {
  color: var(--link-visited);
}

a:focus-visible,
button:focus-visible,
input:focus-visible,
textarea:focus-visible {
  outline: 2px solid var(--focus-ring);
  outline-offset: 2px;
}

fieldset {
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 1rem 1.25rem;
  margin: 1.25rem 0 0;
  background: var(--surface);
  min-width: 0;
}

legend {
  font-size: 1.1rem;
  font-weight: 600;
  padding: 0 0.4rem;
}

.cors-option {
  display: flex;
  align-items: flex-start;
  gap: 0.5rem;
  padding: 0.4rem 0.5rem;
  border-radius: 4px;
}

.cors-option:hover {
  background: var(--hover);
}

.cors-option + .cors-option {
  margin-top: 0.5rem;
}

.cors-option input[type="radio"] {
  margin-top: 0.25rem;
  flex-shrink: 0;
}

.cors-option-body {
  flex: 1;
  min-width: 0;
}

.cors-option label {
  display: block;
  font-weight: 500;
  cursor: pointer;
}

.option-desc {
  margin: 0.2rem 0 0;
  font-size: 0.875rem;
  color: var(--muted);
}

.tool-option {
  display: flex;
  align-items: flex-start;
  gap: 0.5rem;
  padding: 0.25rem 0.5rem;
  border-radius: 4px;
  cursor: pointer;
}

.tool-option:hover {
  background: var(--hover);
}

.tool-option input[type="checkbox"] {
  margin-top: 0.25rem;
  flex-shrink: 0;
}

.tool-option > span {
  flex: 1;
  min-width: 0;
  overflow-wrap: break-word;
}

.unsafe-badge {
  display: inline-flex;
  align-items: center;
  gap: 0.25rem;
  padding: 0.05rem 0.4rem;
  margin-right: 0.35rem;
  border-radius: 4px;
  font-size: 0.78rem;
  font-weight: 600;
  line-height: 1.3;
  white-space: nowrap;
  color: var(--unsafe-text);
  background: var(--unsafe-bg);
  border: 1px solid var(--unsafe-border);
  vertical-align: baseline;
}

input[type="checkbox"],
input[type="radio"] {
  accent-color: var(--accent);
}

.quick-select {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.5rem;
  font-size: 0.9rem;
  margin: 0.75rem 0;
}

.quick-select-label {
  color: var(--muted);
}

.quick-btn {
  padding: 0.25rem 0.65rem;
  background: var(--secondary-bg);
  color: var(--secondary-text);
  border: 1px solid var(--secondary-border);
  border-radius: 4px;
  font-size: 0.85rem;
  font-weight: 500;
  cursor: pointer;
}

.quick-btn:hover {
  background: var(--secondary-hover);
}

.help-text {
  font-size: 0.9rem;
  margin: 0.5rem 0;
}

.field-label {
  display: block;
  font-size: 0.95rem;
  font-weight: 500;
  margin: 0.75rem 0 0.35rem;
}

textarea {
  display: block;
  width: 100%;
  padding: 0.6rem 0.75rem;
  background: var(--input-bg);
  color: var(--input-text);
  border: 1px solid var(--input-border);
  border-radius: 4px;
  font-family: monospace;
  font-size: 0.9rem;
  line-height: 1.4;
}

textarea::placeholder {
  color: var(--muted);
  opacity: 1;
}

input[type="submit"] {
  margin-top: 1rem;
  padding: 0.55rem 1.4rem;
  background: var(--btn-bg);
  color: var(--btn-text);
  border: 1px solid transparent;
  border-radius: 4px;
  cursor: pointer;
  font-size: 0.95rem;
  font-weight: 500;
}

input[type="submit"]:hover {
  background: var(--btn-hover);
}
  </style>
  <script defer>
  function setTools(mode) {
    document.querySelectorAll('input[data-tool]').forEach(cb => {
        if (mode === 'all') cb.checked = true;
        else if (mode === 'none') cb.checked = false;
        else if (mode === 'disable-unsafe' && cb.hasAttribute('data-unsafe')) cb.checked = false;
    });
  }
  </script>
</head>
<body>
<main>
<h1>IDA Pro MCP Config</h1>

<form method="post" action="/config">
"""
        body += (
            f'<input type="hidden" name="csrf_token" '
            f'value="{html.escape(csrf_token)}">\n'
        )
        body += """
<fieldset>
<legend>API Access</legend>
"""
        cors_options = [
            (
                "unrestricted",
                "⛔",
                "Unrestricted",
                "Any website can make requests to this server. A malicious site you visit could access or modify your IDA database.",
            ),
            (
                "local",
                "🏠",
                "Local apps only",
                "Only web apps running on localhost can connect. Remote websites are blocked, but local development tools work.",
            ),
            (
                "direct",
                "🔒",
                "Direct connections only",
                "Browser-based requests are blocked. Only direct clients like curl, MCP tools, or Claude Desktop can connect.",
            ),
        ]
        for value, icon, label, description in cors_options:
            escaped_value = html.escape(value)
            input_id = f"cors-{escaped_value}"
            desc_id = f"{input_id}-desc"
            checked = " checked" if cors_policy == value else ""
            body += (
                '<div class="cors-option">'
                f'<input type="radio" id="{input_id}" name="cors_policy" '
                f'value="{escaped_value}" aria-describedby="{desc_id}"{checked}>'
                '<div class="cors-option-body">'
                f'<label for="{input_id}"><span aria-hidden="true">{html.escape(icon)}</span> {html.escape(label)}</label>'
                f'<p id="{desc_id}" class="option-desc">{html.escape(description)}</p>'
                "</div>"
                "</div>"
            )
        body += "</fieldset>"
        body += '<input type="submit" value="Save">'

        quick_select = """<div class="quick-select" role="group" aria-label="Quick select tools">
  <span class="quick-select-label">Select:</span>
  <button type="button" class="quick-btn" onclick="setTools('all')">All</button>
  <button type="button" class="quick-btn" onclick="setTools('none')">None</button>
  <button type="button" class="quick-btn" onclick="setTools('disable-unsafe')">Disable unsafe</button>
</div>"""

        body += "<fieldset><legend>Enabled Tools</legend>"
        body += (
            '<p class="help-text">'
            '<a href="/profile.txt" download>Export as --profile file</a>'
            "</p>"
        )
        body += quick_select
        for name, func in available_tools.items():
            description = (
                (func.__doc__ or "No description").strip().splitlines()[0].strip()
            )
            unsafe_badge = (
                '<span class="unsafe-badge"><span aria-hidden="true">⚠️</span> Unsafe</span> '
                if name in MCP_UNSAFE
                else ""
            )
            checked = " checked" if name in self.mcp_server.tools.methods else ""
            unsafe_attr = " data-unsafe" if name in MCP_UNSAFE else ""
            body += (
                '<label class="tool-option">'
                f"<input type='checkbox' name='{html.escape(name)}' "
                f"value='{html.escape(name)}'{checked}{unsafe_attr} data-tool>"
                f"<span>{unsafe_badge}{html.escape(name)}: {html.escape(description)}</span>"
                "</label>"
            )
        body += quick_select
        body += "</fieldset>"
        body += '<input type="submit" value="Save">'

        body += "<h2>Import Profile</h2>"
        body += (
            '<p id="profile-help" class="help-text">'
            "Paste profile contents (one tool name per line, <code>#</code> for comments) "
            "to replace the current Enabled Tools selection."
            "</p>"
        )
        body += '<label for="profile-text" class="field-label">Profile contents</label>'
        body += (
            '<textarea id="profile-text" name="profile_text" rows="6" '
            'aria-describedby="profile-help" '
            'placeholder="# paste profile here"></textarea>'
        )
        body += '<input type="submit" name="apply_profile" value="Apply profile">'
        body += "</form></main></body></html>"
        self._send_html(200, body)

    def _handle_config_post(self):
        """Handles the configuration form submission."""
        # Validate Content-Type
        content_type = self.headers.get("content-type", "").split(";")[0].strip()
        if content_type != "application/x-www-form-urlencoded":
            self.send_error(400, f"Unsupported Content-Type: {content_type}")
            return

        body = self._read_body()
        if body is None:
            return
        try:
            postvars = parse_qs(body.decode("utf-8"))
        except UnicodeDecodeError:
            self.send_error(400, "Invalid form encoding")
            return

        # Validate CSRF token (encode as UTF-8 bytes so non-ASCII tokens return 403 cleanly)
        expected_csrf = _get_csrf_token(self.mcp_server)
        submitted_csrf = postvars.get("csrf_token", [""])[0]
        if not submitted_csrf or not hmac.compare_digest(
            submitted_csrf.encode("utf-8"), expected_csrf.encode("utf-8")
        ):
            self.send_error(403, "Invalid CSRF token")
            return

        # Validate CORS policy against explicit allowlist
        cors_policy = postvars.get("cors_policy", [DEFAULT_CORS_POLICY])[0]
        if cors_policy not in VALID_CORS_POLICIES:
            self.send_error(400, "Invalid CORS policy")
            return
        if not _save_and_publish_cors_policy(self.mcp_server, cors_policy):
            self.send_error(500, "Failed to save CORS policy")
            return

        # Update the server's tools strictly within the startup ceiling
        available_tools = _get_available_tools()
        if "apply_profile" in postvars:
            whitelist = parse_profile(postvars.get("profile_text", [""])[0])
            enabled_tools = {name: name in whitelist for name in available_tools.keys()}
        else:
            enabled_tools = {name: name in postvars for name in available_tools.keys()}
        self.mcp_server.tools.methods = {
            name: func
            for name, func in available_tools.items()
            if enabled_tools.get(name)
        }
        config_json_set("enabled_tools", enabled_tools)

        # Redirect back to the config page. No body follows, but under
        # keep-alive that must be signalled explicitly (Content-Length: 0) -
        # under the prior HTTP/1.0-only behavior the connection just closed,
        # which made this ambiguous framing harmless.
        self.send_response(302)
        self.send_header("Location", "/config.html")
        self.send_header("Content-Length", "0")
        self.end_headers()
