import json
import inspect
import logging
import os
import threading
import time
import traceback
from typing import Annotated, Any, Callable, Literal, get_type_hints, get_origin, get_args, Union, TypedDict, TypeAlias, NotRequired, is_typeddict
from types import UnionType

JsonRpcId: TypeAlias = str | int | float | None

# Thread-local storage for current request context (ID + cancel event)
_current_request = threading.local()

# Global pending requests for cancellation
_pending_requests_lock = threading.Lock()
_pending_requests: dict[int | str, threading.Event] = {}


def get_current_request_id() -> JsonRpcId:
    """Get the JSON-RPC request ID of the currently executing request."""
    return getattr(_current_request, "id", None)


def get_current_cancel_event() -> threading.Event | None:
    """Get the cancel event for the currently executing request."""
    return getattr(_current_request, "cancel_event", None)


def register_pending_request(request_id: int | str) -> threading.Event:
    """Register a request as pending and return its cancel event."""
    event = threading.Event()
    with _pending_requests_lock:
        _pending_requests[request_id] = event
    _current_request.cancel_event = event
    return event


def unregister_pending_request(request_id: int | str) -> None:
    """Unregister a pending request."""
    with _pending_requests_lock:
        _pending_requests.pop(request_id, None)
    _current_request.cancel_event = None


def cancel_request(request_id: int | str) -> bool:
    """Signal cancellation for a pending request. Returns True if request was found."""
    with _pending_requests_lock:
        event = _pending_requests.get(request_id)
        if event:
            event.set()
            return True
    return False


def _parse_bool_env(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    value = value.strip().lower()
    if value in ("1", "true", "yes", "on"):
        return True
    if value in ("0", "false", "no", "off"):
        return False
    return default


logger = logging.getLogger(__name__)

_LOG_REQUESTS = _parse_bool_env("IDA_MCP_LOG_REQUESTS", True)
_LOG_SKIP_METHODS = {
    m.strip()
    for m in os.getenv("IDA_MCP_LOG_SKIP_METHODS", "tools/call").split(",")
    if m.strip()
}
JsonRpcParams: TypeAlias = dict[str, Any] | list[Any] | None

class JsonRpcRequest(TypedDict):
    jsonrpc: str
    method: str
    params: NotRequired[JsonRpcParams]
    id: NotRequired[JsonRpcId]

class JsonRpcError(TypedDict):
    code: int
    message: str
    data: NotRequired[Any]

class JsonRpcResponse(TypedDict):
    jsonrpc: str
    result: NotRequired[Any]
    error: NotRequired[JsonRpcError]
    id: JsonRpcId

class JsonRpcException(Exception):
    def __init__(self, code: int, message: str, data: Any = None):
        self.code = code
        self.message = message
        self.data = data


class RequestCancelledError(Exception):
    """Base class for request cancellation errors (LSP error code -32800)."""
    pass

class JsonRpcRegistry:
    def __init__(self):
        self.methods: dict[str, Callable] = {}
        self._cache: dict[Callable, tuple[inspect.Signature, dict, list[str]]] = {}
        self._typeddict_cache: dict[Any, tuple[dict[str, Any], frozenset[str]]] = {}
        self.redact_exceptions = False

    def method(self, func: Callable, name: str | None = None) -> Callable:
        self.methods[name or func.__name__] = func # type: ignore
        return func

    def dispatch(self, request: dict | str | bytes | bytearray) -> JsonRpcResponse | None:
        try:
            if not isinstance(request, dict):
                request = json.loads(request)
            if not isinstance(request, dict):
                return self._error(None, -32600, "Invalid request: must be a JSON object")
        except Exception as e:
            return self._error(None, -32700, "JSON parse error", str(e))

        if request.get("jsonrpc") != "2.0":
            return self._error(None, -32600, "Invalid request: 'jsonrpc' must be '2.0'")

        method = request.get("method")
        if method is None:
            return self._error(None, -32600, "Invalid request: 'method' is required")
        if not isinstance(method, str):
            return self._error(None, -32600, "Invalid request: 'method' must be a string")

        request_id: JsonRpcId = request.get("id")
        is_notification = "id" not in request
        params: JsonRpcParams = request.get("params")

        log_method = (
            _LOG_REQUESTS
            and method not in _LOG_SKIP_METHODS
            and logger.isEnabledFor(logging.DEBUG)
        )
        if log_method:
            params_str = json.dumps(params, default=str)
            if len(params_str) > 200:
                params_str = params_str[:200] + "..."
            logger.debug("[MCP] >> %s(%s)", method, params_str)

        # Set current request ID in thread-local for cancellation tracking
        _current_request.id = request_id
        start_time = time.perf_counter()
        try:
            result = self._call(method, params)
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            if log_method:
                result_str = json.dumps(result, default=str)
                if len(result_str) > 200:
                    result_str = result_str[:200] + "..."
                logger.debug("[MCP] << %s (%.1fms) %s", method, elapsed_ms, result_str)
            if is_notification:
                return None
            return {
                "jsonrpc": "2.0",
                "result": result,
                "id": request_id,
            }
        except JsonRpcException as e:
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            if log_method:
                logger.debug("[MCP] << %s (%.1fms) ERROR: %s", method, elapsed_ms, e.message)
            if is_notification:
                return None
            return self._error(request_id, e.code, e.message, e.data)
        except RequestCancelledError as e:
            # LSP error code -32800: Request cancelled
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            if log_method:
                logger.debug("[MCP] << %s (%.1fms) CANCELLED", method, elapsed_ms)
            if is_notification:
                return None
            return self._error(request_id, -32800, str(e) or "Request cancelled")
        except Exception as e:
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            if log_method:
                logger.debug("[MCP] << %s (%.1fms) EXCEPTION: %s", method, elapsed_ms, e)
            if is_notification:
                return None
            error = self.map_exception(e)
            return self._error(request_id, error["code"], error["message"], error.get("data"))
        finally:
            _current_request.id = None

    def map_exception(self, e: Exception) -> JsonRpcError:
        if self.redact_exceptions:
            return {
                "code": -32603,
                "message": f"Internal Error: {str(e)}",
            }
        return {
            "code": -32603,
            "message": "\n".join(traceback.format_exception(e)).strip() + "\n\nPlease report a bug!",
        }

    def _call(self, method: str, params: Any) -> Any:
        if method not in self.methods:
            raise JsonRpcException(-32601, f"Method '{method}' not found")

        func = self.methods[method]

        # Check for cached reflection data
        if func not in self._cache:
            sig = inspect.signature(func)
            hints = get_type_hints(func)
            hints.pop("return", None)

            # Determine required vs optional parameters
            required_params = []
            for param_name, param in sig.parameters.items():
                if param.default is inspect.Parameter.empty:
                    required_params.append(param_name)

            self._cache[func] = (sig, hints, required_params)

        sig, hints, required_params = self._cache[func]

        # Handle None params
        if params is None:
            if len(required_params) == 0:
                return func()
            else:
                raise JsonRpcException(-32602, "Missing required params")

        # Convert list params to dict by parameter names
        if isinstance(params, list):
            if len(params) < len(required_params):
                raise JsonRpcException(
                    -32602,
                    f"Invalid params: expected at least {len(required_params)} arguments, got {len(params)}"
                )
            if len(params) > len(sig.parameters):
                raise JsonRpcException(
                    -32602,
                    f"Invalid params: expected at most {len(sig.parameters)} arguments, got {len(params)}"
                )
            params = dict(zip(sig.parameters.keys(), params))

        # Validate dict params
        if isinstance(params, dict):
            # Check all required params are present
            missing = set(required_params) - set(params.keys())
            if missing:
                raise JsonRpcException(
                    -32602,
                    f"Invalid params: missing required parameters: {list(missing)}"
                )

            # Check no extra params
            extra = set(params.keys()) - set(sig.parameters.keys())
            if extra:
                raise JsonRpcException(
                    -32602,
                    f"Invalid params: unexpected parameters: {list(extra)}"
                )

            validated_params = {}
            for param_name, value in params.items():
                # If no type hint, pass through without validation
                if param_name not in hints:
                    validated_params[param_name] = value
                    continue

                validated_params[param_name] = self._validate_value(
                    value, hints[param_name], param_name
                )

            return func(**validated_params)

        else:
            raise JsonRpcException(-32602, "Invalid params: must be array or object")

    def _get_typeddict_spec(self, td_type: Any) -> tuple[dict[str, Any], frozenset[str]]:
        cached = self._typeddict_cache.get(td_type)
        if cached is not None:
            return cached
        origin = get_origin(td_type)
        base_td = origin if origin is not None and is_typeddict(origin) else td_type
        hints = get_type_hints(base_td, include_extras=True)
        if origin is not None and is_typeddict(origin):
            type_params = getattr(origin, "__parameters__", ())
            type_args = get_args(td_type)
            mapping = dict(zip(type_params, type_args))
            if mapping:
                hints = {k: self._substitute_typevars(v, mapping) for k, v in hints.items()}
        required_keys = frozenset(getattr(base_td, "__required_keys__", set(hints.keys())))
        spec = (hints, required_keys)
        self._typeddict_cache[td_type] = spec
        return spec

    @classmethod
    def _substitute_typevars(cls, tp: Any, mapping: dict[Any, Any]) -> Any:
        if tp in mapping:
            return mapping[tp]
        origin = get_origin(tp)
        if origin is None:
            return tp
        args = get_args(tp)
        if not args:
            return tp
        new_args = tuple(cls._substitute_typevars(a, mapping) for a in args)
        if new_args == args:
            return tp
        if origin is UnionType:
            res = new_args[0]
            for item in new_args[1:]:
                res = res | item
            return res
        try:
            return origin[new_args if len(new_args) > 1 else new_args[0]]
        except TypeError:
            return tp

    @staticmethod
    def _format_type_name(tp: Any) -> str:
        if isinstance(tp, type):
            return tp.__name__
        return str(tp)

    def _validate_value(self, value: Any, expected_type: Any, path: str) -> Any:
        if expected_type is Any:
            return value

        origin = get_origin(expected_type)
        args = get_args(expected_type)

        # Unwrap Annotated[T, ...] and NotRequired[T]
        if origin is Annotated and args:
            return self._validate_value(value, args[0], path)
        if origin is NotRequired and args:
            return self._validate_value(value, args[0], path)

        # Handle Literal[v1, v2, ...] (before None check so Literal[None] works)
        if origin is Literal:
            if any(type(value) is type(allowed) and value == allowed for allowed in args):
                return value
            raise JsonRpcException(
                -32602,
                f"Invalid params: {path} must be one of {list(args)!r}, got {value!r}",
            )

        # Handle None/null
        if value is None:
            if expected_type is type(None):
                return None
            if origin in (Union, UnionType) and type(None) in args:
                return None
            raise JsonRpcException(-32602, f"Invalid params: {path} cannot be null")

        # Handle Union types (int | str, Optional[int], etc.)
        if origin in (Union, UnionType):
            # HACK: Try to parse str as JSON for non-str unions
            #
            # When JSON schema says one field is "object", Claude Code
            # (and maybe other MCP clients) can't (or won't) detect
            # that the field is actually a dict/list. Instead, they
            # treat the field as a string containing JSON object.
            #
            # To work around this, if the expected type is a Union
            # that does not include str, and the provided value is
            # a str, we try to parse it as JSON first.
            has_str = any(
                (get_args(t)[0] if get_origin(t) is Annotated else t) is str
                for t in args
            )
            if not has_str and isinstance(value, str):
                try:
                    value = json.loads(value)
                except json.JSONDecodeError:
                    pass

            for arg_type in args:
                if arg_type is type(None):
                    continue
                try:
                    return self._validate_value(value, arg_type, path)
                except JsonRpcException:
                    continue

            raise JsonRpcException(
                -32602,
                "Invalid params: expected {} for {}, got {}".format(
                    " | ".join(self._format_type_name(t) for t in args),
                    path,
                    type(value).__name__,
                ),
            )

        # Handle TypedDict (plain or parameterized generic TypedDict)
        if is_typeddict(expected_type) or (origin is not None and is_typeddict(origin)):
            if not isinstance(value, dict):
                raise JsonRpcException(
                    -32602,
                    f"Invalid params: {path} expected dict, got {type(value).__name__}",
                )
            td_hints, required_keys = self._get_typeddict_spec(expected_type)
            missing = required_keys - set(value.keys())
            if missing:
                raise JsonRpcException(
                    -32602,
                    f"Invalid params: {path} missing required keys: {sorted(missing)}",
                )
            extra = set(value.keys()) - set(td_hints.keys())
            if extra:
                raise JsonRpcException(
                    -32602,
                    f"Invalid params: {path} unexpected keys: {sorted(extra)}",
                )
            validated_dict = {}
            for k, v in value.items():
                validated_dict[k] = self._validate_value(v, td_hints[k], f"{path}.{k}")
            return validated_dict

        # Handle generic list[T]
        if origin is list:
            if not isinstance(value, list):
                raise JsonRpcException(
                    -32602,
                    f"Invalid params: {path} expected list, got {type(value).__name__}",
                )
            if args:
                item_type = args[0]
                return [
                    self._validate_value(item, item_type, f"{path}[{idx}]")
                    for idx, item in enumerate(value)
                ]
            return value

        # Handle generic dict[K, V]
        if origin is dict:
            if not isinstance(value, dict):
                raise JsonRpcException(
                    -32602,
                    f"Invalid params: {path} expected dict, got {type(value).__name__}",
                )
            if len(args) == 2:
                key_type, val_type = args
                validated_map = {}
                for k, v in value.items():
                    vk = self._validate_value(k, key_type, f"{path}.<key>")
                    vv = self._validate_value(v, val_type, f"{path}[{k!r}]")
                    validated_map[vk] = vv
                return validated_map
            return value

        # Handle other generic container types
        if origin is not None:
            if not isinstance(value, origin):
                raise JsonRpcException(
                    -32602,
                    f"Invalid params: {path} expected {origin.__name__}, got {type(value).__name__}",
                )
            return value

        # Handle basic types
        if isinstance(expected_type, type):
            if expected_type is bool:
                if not isinstance(value, bool):
                    raise JsonRpcException(
                        -32602,
                        f"Invalid params: {path} expected bool, got {type(value).__name__}",
                    )
                return value
            if expected_type is int:
                if isinstance(value, bool) or not isinstance(value, int):
                    raise JsonRpcException(
                        -32602,
                        f"Invalid params: {path} expected int, got {type(value).__name__}",
                    )
                return value
            if expected_type is float:
                if isinstance(value, bool) or not isinstance(value, (int, float)):
                    raise JsonRpcException(
                        -32602,
                        f"Invalid params: {path} expected float, got {type(value).__name__}",
                    )
                return float(value)
            if not isinstance(value, expected_type):
                raise JsonRpcException(
                    -32602,
                    f"Invalid params: {path} expected {expected_type.__name__}, got {type(value).__name__}",
                )
            return value

        return value

    def _error(self, request_id: JsonRpcId, code: int, message: str, data: Any = None) -> JsonRpcResponse | None:
        error: JsonRpcError = {
            "code": code,
            "message": message,
        }
        if data is not None:
            error["data"] = data
        return {
            "jsonrpc": "2.0",
            "error": error,
            "id": request_id,
        }
