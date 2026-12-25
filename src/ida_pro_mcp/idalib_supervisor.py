"""Headless idalib MCP supervisor.

This module is the public ``idalib-mcp`` entry point. It intentionally does
not import idapro/IDAPython modules. Instead it exposes the MCP transport and
routes IDA-facing calls to per-database ``idalib_server`` worker subprocesses.
"""

from __future__ import annotations

import argparse
from collections import OrderedDict, deque
import http.client
import importlib.util
import json
import logging
import os
import re
import signal
import socket
import subprocess
import sys
import time
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from threading import Event, RLock, local as thread_local
from typing import Annotated, Any, TypedDict
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlparse, urlunparse


logger = logging.getLogger(__name__)

_DATABASE_ARG = "database"
_DATABASE_ARG_SCHEMA = {
    "type": "string",
    "description": (
        "Session ID returned by idb_open. Use idb_list to enumerate "
        "open sessions."
    ),
}
_DATABASE_REQUIRED_ERROR = (
    "database is required. Pass database=<session_id> with every tool call. "
    "Open a session with idb_open or enumerate with idb_list."
)

IDB_OPEN_MODES = {
    "prefer_headless",
    "force_headless",
    "prefer_gui",
    "force_gui",
}

IDB_MANAGEMENT_TOOLS = {
    "idb_open",
    "idb_list",
    "idb_close",
}

def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, "").strip() or default)
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "").strip() or default)
    except ValueError:
        return default


# A worker cannot answer a ping while a tool occupies its IDA main thread, so
# probing must separate "process gone" (reap) from "alive but busy" (wait).
WORKER_TCP_HEALTH_TIMEOUT_SEC = _env_float("IDA_MCP_HEALTH_TCP_TIMEOUT", 2.0)
WORKER_RPC_HEALTH_TIMEOUT_SEC = _env_float("IDA_MCP_HEALTH_RPC_TIMEOUT", 10.0)
WORKER_QUICK_TCP_TIMEOUT_SEC = 0.5
WORKER_QUICK_RPC_TIMEOUT_SEC = 2.0
WORKER_HEALTH_RETRIES = int(_env_float("IDA_MCP_HEALTH_RETRIES", 3))
WORKER_HEALTH_RETRY_BACKOFF_SEC = _env_float("IDA_MCP_HEALTH_RETRY_BACKOFF", 1.0)
WORKER_HEALTH_CACHE_TTL_SEC = _env_float("IDA_MCP_HEALTH_CACHE_TTL", 5.0)
_STALE_SOCKET_ERRORS = (
    http.client.RemoteDisconnected,
    http.client.BadStatusLine,
    ConnectionResetError,
    BrokenPipeError,
)
# How long a live-but-silent worker is tolerated before counting as wedged.
# Generous: analysing a large database legitimately takes a while. 0 disables.
WORKER_WEDGED_GRACE_SEC = _env_float("IDA_MCP_WEDGED_GRACE_SEC", 1800.0)
# Backstop on a forwarded tools/call; the worker has its own per-tool
# timeouts. 0 waits indefinitely.
WORKER_CALL_TIMEOUT_SEC = _env_float("IDA_MCP_WORKER_CALL_TIMEOUT", 900.0)

PARTIAL_DATABASE_EXTENSIONS = (".id0", ".id1", ".id2", ".nam", ".til")

# Upper bound (seconds) on how long a worker may take to open and auto-analyze a
# binary before it is reaped and an error is returned. A malformed or hostile
# binary can drive IDA's auto-analysis into an effectively unbounded loop; with
# no limit this silently wedges the worker process (and the blocking supervisor
# RPC waiting on it) forever, with no progress feedback and no recovery.
# Set IDA_MCP_OPEN_TIMEOUT=0 to wait indefinitely (previous behavior).
WORKER_OPEN_TIMEOUT_SEC = _env_float("IDA_MCP_OPEN_TIMEOUT", 1800.0)

# Short startup timeout when spawning a schema-only worker for tools/list or
# resources/list discovery so stdio/HTTP clients are never blocked for 120s.
# Set IDA_MCP_SCHEMA_WORKER_TIMEOUT=0 to disable the short timeout.
WORKER_SCHEMA_TIMEOUT_SEC = _env_float("IDA_MCP_SCHEMA_WORKER_TIMEOUT", 5.0)

_OUTPUT_PATH_RE = re.compile(r"^/output/([a-f0-9-]+)\.(\w+)$")
_OUTPUT_OWNER_CACHE_MAX = 512
_PROXY_SKIP_RESPONSE_HEADERS = frozenset(
    {
        "transfer-encoding",
        "connection",
        "keep-alive",
        "date",
        "server",
        "content-length",
    }
)


def _import_zeromcp():
    """Import vendored zeromcp without importing ida_mcp/__init__.py."""
    import http.server  # noqa: F401 - prevent local http.py shadowing stdlib

    pkg_dir = Path(__file__).resolve().parent / "ida_mcp"
    sys.path.insert(0, str(pkg_dir))
    try:
        from zeromcp import (  # type: ignore
            EXTERNAL_BASE_HEADER,
            McpHttpRequestHandler,
            McpServer,
            ToolErrorResult,
            build_tool_call_envelope,
            get_current_request_external_base_url,
        )
    finally:
        sys.path.remove(str(pkg_dir))
    return (
        EXTERNAL_BASE_HEADER,
        McpHttpRequestHandler,
        McpServer,
        ToolErrorResult,
        build_tool_call_envelope,
        get_current_request_external_base_url,
    )


(
    EXTERNAL_BASE_HEADER,
    McpHttpRequestHandler,
    McpServer,
    ToolErrorResult,
    build_tool_call_envelope,
    get_current_request_external_base_url,
) = _import_zeromcp()


def _import_discovery():
    """Import pure-Python GUI instance discovery without importing ida_mcp."""
    path = Path(__file__).resolve().parent / "ida_mcp" / "discovery.py"
    spec = importlib.util.spec_from_file_location("ida_pro_mcp_idalib_supervisor_discovery", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not import discovery module from {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_discovery = _import_discovery()


def _discovered_instance_backend(instance: dict[str, Any]) -> str:
    backend = instance.get("backend")
    if backend == "worker":
        return "worker"
    if backend == "gui":
        return "gui"
    return "gui"


class IdalibSessionInfo(TypedDict):
    session_id: str
    input_path: str
    filename: str
    created_at: str
    last_accessed: str
    is_analyzing: bool
    metadata: dict[str, Any]


class IdalibSessionListInfo(IdalibSessionInfo, total=False):
    is_active: bool
    busy: bool
    backend: str
    owned: bool
    adopted: bool
    pid: int | None
    worker_pid: int | None


class IdalibOpenResult(TypedDict, total=False):
    success: bool
    session: IdalibSessionInfo
    warmup: dict[str, Any] | None
    message: str
    error: str


class IdalibListResult(TypedDict, total=False):
    sessions: list[IdalibSessionListInfo]
    count: int
    error: str


class IdalibCloseResult(TypedDict, total=False):
    success: bool
    session_id: str
    backend: str
    owned: bool
    saved: bool | None
    save_error: str
    message: str
    error: str


@dataclass
class WorkerSession:
    session_id: str
    input_path: str
    filename: str
    created_at: datetime = field(default_factory=datetime.now)
    last_accessed: datetime = field(default_factory=datetime.now)
    is_analyzing: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)
    host: str = "127.0.0.1"
    port: int = 0
    process: subprocess.Popen | None = None
    backend: str = "worker"
    owned: bool = True
    pid: int | None = None
    last_warmup: dict[str, Any] | None = None
    unresponsive_since: float | None = None
    last_healthy_at: float | None = None

    def to_dict(self) -> IdalibSessionInfo:
        return {
            "session_id": self.session_id,
            "input_path": self.input_path,
            "filename": self.filename,
            "created_at": self.created_at.isoformat(),
            "last_accessed": self.last_accessed.isoformat(),
            "is_analyzing": self.is_analyzing,
            "metadata": self.metadata,
        }

    def to_list_dict(self, *, active: bool | None = None) -> IdalibSessionListInfo:
        return {
            **self.to_dict(),
            "is_active": self.is_alive() if active is None else active,
            "backend": self.backend,
            "owned": self.owned,
            "adopted": True,
            "pid": self.pid,
            "worker_pid": self.process.pid if self.process is not None else None,
        }

    def is_alive(self) -> bool:
        if self.backend == "gui":
            try:
                return bool(_discovery.probe_instance(self.host, self.port, timeout=0.5))
            except Exception:
                return False
        return self.process is not None and self.process.poll() is None


class _WorkerConnectError(ConnectionError):
    """The socket failed to connect before any request bytes were sent."""


class IdalibSupervisor:
    def __init__(
        self,
        mcp: Any,
        *,
        max_workers: int = 4,
        worker_args: list[str] | None = None,
    ):
        self.mcp = mcp
        self.max_workers = max_workers
        self.worker_args = worker_args or []
        self.sessions: dict[str, WorkerSession] = {}
        self.path_to_session: dict[str, str] = {}
        self._cancel_executor = ThreadPoolExecutor(
            max_workers=8,
            thread_name_prefix="idalib-cancel",
        )
        self._schema_worker: WorkerSession | None = None
        self._tools_cache: dict[tuple[str, ...], str] = {}
        self._resources_cache: dict[str, str] = {}
        self._http_pool: dict[tuple[str, int, float | None], deque[http.client.HTTPConnection]] = {}
        self._http_pool_lock = RLock()
        self._lock = RLock()
        self._pending_worker_spawns: int = 0
        self._opening_paths: dict[str, Event] = {}
        self._schema_spawn_event: Event | None = None
        self._shutdown_gen: int = 0
        self._output_owners: OrderedDict[str, str] = OrderedDict()
        self._spawn_ready_timeout = thread_local()

    def _acquire_worker_conn(
        self, host: str, port: int, timeout: float | None
    ) -> tuple[http.client.HTTPConnection, bool]:
        key = (host, port, timeout)
        expected_cls = http.client.HTTPConnection
        with self._http_pool_lock:
            bucket = self._http_pool.get(key)
            while bucket:
                conn = bucket.popleft()
                if type(conn) is expected_cls:
                    return conn, True
                try:
                    conn.close()
                except Exception:
                    pass
        return expected_cls(host, port, timeout=timeout), False

    def _release_worker_conn(
        self, host: str, port: int, timeout: float | None, conn: http.client.HTTPConnection
    ) -> None:
        if type(conn) is not http.client.HTTPConnection:
            try:
                conn.close()
            except Exception:
                pass
            return
        key = (host, port, timeout)
        with self._http_pool_lock:
            bucket = self._http_pool.setdefault(key, deque())
            if len(bucket) < 8:
                bucket.append(conn)
                return
        try:
            conn.close()
        except Exception:
            pass

    def _close_worker_conns(self, host: str, port: int) -> None:
        to_close: list[http.client.HTTPConnection] = []
        with self._http_pool_lock:
            keys = [k for k in self._http_pool if k[0] == host and k[1] == port]
            for k in keys:
                to_close.extend(self._http_pool.pop(k, ()))
        for conn in to_close:
            try:
                conn.close()
            except Exception:
                pass

    def _close_all_worker_conns(self) -> None:
        to_close: list[http.client.HTTPConnection] = []
        with self._http_pool_lock:
            for bucket in self._http_pool.values():
                to_close.extend(bucket)
            self._http_pool.clear()
        for conn in to_close:
            try:
                conn.close()
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Worker process lifecycle
    # ------------------------------------------------------------------

    def _pick_port(self) -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            return int(sock.getsockname()[1])

    def _spawn_worker(self) -> WorkerSession:
        port = self._pick_port()
        cmd = [
            sys.executable,
            "-m",
            "ida_pro_mcp.idalib_server",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            *self.worker_args,
        ]
        logger.info("Spawning idalib worker on 127.0.0.1:%d", port)
        # Detach so the worker survives this supervisor's exit: on Windows
        # spawn in a new process group; on Unix put it in its own session.
        creationflags = 0
        start_new_session = False
        if os.name == "nt":
            creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            start_new_session = True
        process = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
            start_new_session=start_new_session,
        )
        worker = WorkerSession(
            session_id=f"__worker_schema_{uuid.uuid4().hex[:8]}",
            input_path="",
            filename="",
            host="127.0.0.1",
            port=port,
            process=process,
            backend="worker",
            owned=True,
            pid=process.pid,
        )
        ready_timeout = getattr(self._spawn_ready_timeout, "value", None)
        try:
            self._wait_worker_ready(
                worker,
                timeout=ready_timeout if ready_timeout is not None else 120.0,
            )
        except Exception:
            self._terminate_worker(worker)
            raise
        return worker

    def _wait_worker_ready(self, worker: WorkerSession, timeout: float = 120.0) -> None:
        deadline = time.monotonic() + timeout
        last_error: Exception | None = None
        while time.monotonic() < deadline:
            if worker.process is not None and worker.process.poll() is not None:
                raise RuntimeError(
                    f"idalib worker exited early with code {worker.process.returncode}"
                )
            try:
                self._worker_rpc(worker, {"jsonrpc": "2.0", "id": 1, "method": "ping"}, timeout=2.0)
                return
            except Exception as e:
                last_error = e
                time.sleep(0.2)
        raise TimeoutError(f"idalib worker did not become ready: {last_error}")

    def _terminate_worker(self, worker: WorkerSession) -> None:
        self._close_worker_conns(worker.host, worker.port)
        with self._lock:
            worker.last_healthy_at = None
        if worker.backend != "worker" or not worker.owned:
            return
        proc = worker.process
        if proc is None or proc.poll() is not None:
            return
        try:
            proc.terminate()
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
            proc.wait(timeout=5)

    @staticmethod
    def _partial_database_paths(input_path: str) -> tuple[Path, ...]:
        base = Path(input_path)
        return tuple(
            base.with_name(base.name + ext)
            for ext in PARTIAL_DATABASE_EXTENSIONS
        )

    @classmethod
    def _existing_partial_database_parts(cls, input_path: str) -> set[Path]:
        return {
            part
            for part in cls._partial_database_paths(input_path)
            if part.exists()
        }

    @classmethod
    def _cleanup_partial_database(
        cls,
        input_path: str,
        *,
        preserve: set[Path] | None = None,
    ) -> None:
        """Remove leftover unpacked IDA database parts after a failed/aborted open.

        When a worker is reaped mid-open (for example on an analysis timeout), the
        partially written .id0/.id1/.id2/.nam/.til files are left next to the input.
        IDA then rejects every subsequent open of that path with
        "database is corrupted beyond repair", turning a one-off failure into a
        permanent one. The packed .i64/.idb (a complete saved database) and any
        unpacked parts that predated this open attempt are kept.
        """
        preserved = preserve or set()
        for part in cls._partial_database_paths(input_path):
            if part in preserved:
                continue
            try:
                if part.exists():
                    part.unlink()
            except OSError:
                pass

    def shutdown(self) -> None:
        """Forget local session state without killing persistent workers.

        Spawned workers self-exit after their idle TTL. The only process the
        supervisor is responsible for is the schema worker, which is
        supervisor-private and has no DB; terminate it explicitly.
        """
        with self._lock:
            self._shutdown_gen += 1
            schema = self._schema_worker
            self.sessions.clear()
            self.path_to_session.clear()
            self._schema_worker = None
        if schema is not None:
            self._terminate_worker(schema)
        self._close_all_worker_conns()

    def _schema_or_idle_worker(self, *, timeout: float | None = None) -> WorkerSession:
        while True:
            spawn_event: Event | None = None
            wait_event: Event | None = None
            with self._lock:
                for worker in self.sessions.values():
                    if worker.backend == "worker" and worker.is_alive():
                        return worker
                if self._schema_worker is not None and self._schema_worker.is_alive():
                    return self._schema_worker
                if self._schema_spawn_event is not None:
                    wait_event = self._schema_spawn_event
                else:
                    spawn_event = Event()
                    self._schema_spawn_event = spawn_event
                    start_gen = self._shutdown_gen

            if wait_event is not None:
                if not wait_event.wait(timeout=timeout):
                    raise TimeoutError("Timed out waiting for idalib schema worker")
                continue

            worker: WorkerSession | None = None
            prev_timeout = getattr(self._spawn_ready_timeout, "value", None)
            self._spawn_ready_timeout.value = timeout
            try:
                worker = self._spawn_worker()
                existing: WorkerSession | None = None
                aborted = False
                with self._lock:
                    if self._shutdown_gen != start_gen:
                        aborted = True
                    elif self._schema_worker is not None and self._schema_worker.is_alive():
                        existing = self._schema_worker
                    else:
                        self._schema_worker = worker
                if aborted:
                    self._terminate_worker(worker)
                    raise RuntimeError("Supervisor was shut down while spawning schema worker")
                if existing is not None:
                    self._terminate_worker(worker)
                    return existing
                return worker
            finally:
                self._spawn_ready_timeout.value = prev_timeout
                with self._lock:
                    if self._schema_spawn_event is spawn_event:
                        self._schema_spawn_event = None
                if spawn_event is not None:
                    spawn_event.set()

    def _take_schema_worker_for_session(self) -> WorkerSession | None:
        if self._schema_worker is not None and self._schema_worker.is_alive():
            worker = self._schema_worker
            self._schema_worker = None
            return worker
        self._schema_worker = None
        return None

    def _prune_dead_worker_sessions_locked(self) -> list[WorkerSession]:
        """Unregister exited owned worker sessions under self._lock without I/O.

        Returns the pruned sessions so callers can terminate them outside self._lock.
        """
        stale_session_ids = [
            session.session_id
            for session in self.sessions.values()
            if session.backend == "worker" and session.owned and self._process_exited(session)
        ]
        pruned: list[WorkerSession] = []
        for session_id in stale_session_ids:
            stale = self._unregister_session_locked(session_id)
            if stale is not None:
                pruned.append(stale)
        return pruned

    def _reserve_worker_slot_locked(
        self,
    ) -> tuple[WorkerSession | None, list[WorkerSession], bool]:
        """Reserve a worker slot under self._lock without spawning or terminating."""
        pruned = self._prune_dead_worker_sessions_locked()
        owned_workers = sum(
            1
            for session in self.sessions.values()
            if session.backend == "worker" and session.owned and session.is_alive()
        )
        if (
            self.max_workers > 0
            and (owned_workers + self._pending_worker_spawns) >= self.max_workers
        ):
            return None, pruned, False
        worker = self._take_schema_worker_for_session()
        self._pending_worker_spawns += 1
        return worker, pruned, True

    def _release_worker_slot(self) -> None:
        with self._lock:
            if self._pending_worker_spawns > 0:
                self._pending_worker_spawns -= 1

    def _allocate_worker(self) -> WorkerSession:
        """Two-phase worker allocation: reserve slot under lock, spawn outside lock.

        Callers must release the reserved slot either atomically under self._lock
        when registering the session, or via `_release_worker_slot()` in `finally`.
        """
        with self._lock:
            worker, pruned, reserved = self._reserve_worker_slot_locked()
        for stale in pruned:
            self._terminate_worker(stale)
        if not reserved:
            raise RuntimeError(
                f"Maximum idalib worker count reached ({self.max_workers}). "
                "Wait for an existing worker to be released or increase --max-workers."
            )
        if worker is not None:
            return worker
        try:
            return self._spawn_worker()
        except Exception:
            self._release_worker_slot()
            raise

    # ------------------------------------------------------------------
    # JSON-RPC forwarding
    # ------------------------------------------------------------------

    def _worker_request_path(self) -> str:
        enabled = sorted(getattr(self.mcp._enabled_extensions, "data", set()))
        if enabled:
            return f"/mcp?ext={','.join(enabled)}"
        return "/mcp"

    def _worker_request_headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Connection": "keep-alive",
        }
        proto_version = getattr(self.mcp._protocol_version, "data", None) or getattr(
            self.mcp, "_stdio_protocol_version", None
        )
        if proto_version:
            headers["Mcp-Protocol-Version"] = proto_version
        external_base_url = get_current_request_external_base_url()
        if external_base_url:
            headers[EXTERNAL_BASE_HEADER] = external_base_url
        return headers

    def _worker_rpc(
        self,
        worker: WorkerSession,
        payload: dict[str, Any],
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        path = self._worker_request_path()
        headers = self._worker_request_headers()
        is_tool_call = payload.get("method") == "tools/call"
        conn, reused = self._acquire_worker_conn(worker.host, worker.port, timeout)
        while True:
            keep_conn = False
            try:
                if is_tool_call and not reused:
                    try:
                        conn.connect()
                    except OSError as exc:
                        raise _WorkerConnectError(str(exc)) from exc
                conn.request("POST", path, body, headers)
                response = conn.getresponse()
                raw = response.read().decode("utf-8")
                if response.status >= 400:
                    with self._lock:
                        worker.last_healthy_at = None
                    raise RuntimeError(f"HTTP {response.status} {response.reason}: {raw}")
                keep_conn = not getattr(response, "will_close", False)
                with self._lock:
                    worker.last_healthy_at = time.monotonic()
                    worker.unresponsive_since = None
                if response.status == 202 and not raw.strip():
                    return {}
                return json.loads(raw)
            except _STALE_SOCKET_ERRORS:
                try:
                    conn.close()
                except Exception:
                    pass
                # A tool may already have changed the database when the response is lost.
                if reused and not is_tool_call:
                    conn = http.client.HTTPConnection(worker.host, worker.port, timeout=timeout)
                    reused = False
                    continue
                with self._lock:
                    worker.last_healthy_at = None
                raise
            except Exception:
                with self._lock:
                    worker.last_healthy_at = None
                raise
            finally:
                if keep_conn:
                    self._release_worker_conn(worker.host, worker.port, timeout, conn)
                else:
                    try:
                        conn.close()
                    except Exception:
                        pass

    def _remember_output_owner(self, response: Any, session_id: str) -> None:
        if not isinstance(response, dict):
            return
        result = response.get("result")
        if not isinstance(result, dict):
            return
        meta = result.get("_meta")
        if not isinstance(meta, dict):
            return
        ida_meta = meta.get("ida_mcp")
        if not isinstance(ida_meta, dict):
            return
        output_id = ida_meta.get("output_id")
        if not isinstance(output_id, str) or not output_id:
            return
        with self._lock:
            self._output_owners.pop(output_id, None)
            self._output_owners[output_id] = session_id
            while len(self._output_owners) > _OUTPUT_OWNER_CACHE_MAX:
                self._output_owners.popitem(last=False)

    def _fetch_worker_output(
        self,
        worker: WorkerSession,
        path: str,
        *,
        timeout: float | None = 30.0,
    ) -> tuple[int, str, list[tuple[str, str]], bytes]:
        conn, reused = self._acquire_worker_conn(worker.host, worker.port, timeout)
        while True:
            keep_conn = False
            try:
                conn.request("GET", path, headers={"Connection": "keep-alive"})
                response = conn.getresponse()
                body = response.read()
                keep_conn = response.status < 400 and not getattr(response, "will_close", False)
                return response.status, response.reason, response.getheaders(), body
            except _STALE_SOCKET_ERRORS:
                try:
                    conn.close()
                except Exception:
                    pass
                if reused:
                    conn = http.client.HTTPConnection(worker.host, worker.port, timeout=timeout)
                    reused = False
                    continue
                raise
            finally:
                if keep_conn:
                    self._release_worker_conn(worker.host, worker.port, timeout, conn)
                else:
                    try:
                        conn.close()
                    except Exception:
                        pass

    def proxy_output_download(
        self,
        path: str,
        *,
        output_id: str | None = None,
        timeout: float | None = 30.0,
    ) -> tuple[int, str, list[tuple[str, str]], bytes] | None:
        """Proxy GET /output/<id>.<ext> to the owning worker (with fallback across active sessions)."""
        candidates: list[WorkerSession] = []
        seen_ids: set[str] = set()
        with self._lock:
            if output_id:
                owner_id = self._output_owners.get(output_id)
                if owner_id and owner_id in self.sessions:
                    candidates.append(self.sessions[owner_id])
                    seen_ids.add(owner_id)
            for sid, session in self.sessions.items():
                if sid not in seen_ids:
                    candidates.append(session)
                    seen_ids.add(sid)

        last_not_found: tuple[int, str, list[tuple[str, str]], bytes] | None = None
        last_error: Exception | None = None
        for worker in candidates:
            try:
                status, reason, resp_headers, body = self._fetch_worker_output(
                    worker, path, timeout=timeout
                )
            except Exception as e:
                last_error = e
                continue
            if status != 404:
                return status, reason, resp_headers, body
            last_not_found = (status, reason, resp_headers, body)

        if last_not_found is not None:
            return last_not_found
        if last_error is not None:
            raise last_error
        return None

    def forward_cancellation(self, payload: dict[str, Any]) -> list[Future]:
        """Best-effort async fan-out of notifications/cancelled to active workers."""
        with self._lock:
            active_sessions = list(self.sessions.values())

        def _send_one(target: WorkerSession) -> None:
            try:
                self._worker_rpc(target, payload, timeout=2.0)
            except Exception:
                logger.debug(
                    "Best-effort cancellation forward failed for session %s",
                    target.session_id,
                    exc_info=True,
                )

        futures: list[Future] = []
        for session in active_sessions:
            if self._process_exited(session):
                continue
            try:
                futures.append(self._cancel_executor.submit(_send_one, session))
            except RuntimeError:
                break
        return futures

    def call_worker_tool(
        self,
        worker: WorkerSession,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> Any:
        response = self._worker_rpc(
            worker,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments or {}},
            },
            timeout=timeout,
        )
        if "error" in response:
            raise RuntimeError(response["error"].get("message", "Unknown worker error"))
        result = response.get("result", {})
        if result.get("isError"):
            content = result.get("content") or []
            message = content[0].get("text", "Unknown worker tool error") if content else "Unknown worker tool error"
            raise RuntimeError(message)
        return result.get("structuredContent")

    # ------------------------------------------------------------------
    # Session management
    # ------------------------------------------------------------------

    def _normalize_input_path(self, input_path: str) -> str:
        path = Path(input_path)
        if not path.exists():
            raise FileNotFoundError(f"Input file not found: {input_path}")
        return str(path.resolve())

    def _path_key(self, path: str) -> str:
        return os.path.normcase(str(Path(path).resolve()))

    def _candidate_idb_paths(self, resolved_path: str) -> set[str]:
        path = Path(resolved_path)
        candidates = {self._path_key(str(path))}
        lower_name = path.name.lower()
        if not lower_name.endswith((".i64", ".idb")):
            candidates.add(self._path_key(str(path) + ".i64"))
            candidates.add(self._path_key(str(path) + ".idb"))
        return candidates

    def _find_instance_for_path(
        self, resolved_path: str, *, backend: str | None = None
    ) -> dict[str, Any] | None:
        """Find a registered IDA instance (GUI or persistent worker) that has
        `resolved_path` open. If `backend` is given, only return instances of
        that backend type."""
        candidates = self._candidate_idb_paths(resolved_path)
        try:
            instances = _discovery.discover_instances()
        except Exception:
            logger.debug("Instance discovery failed", exc_info=True)
            return None

        matches = []
        for instance in instances:
            instance_backend = _discovered_instance_backend(instance)
            if backend is not None and instance_backend != backend:
                continue
            idb_path = str(instance.get("idb_path") or "")
            if not idb_path:
                continue
            try:
                idb_key = self._path_key(idb_path)
            except Exception:
                idb_key = os.path.normcase(idb_path)
            if idb_key in candidates:
                matches.append(instance)

        if len(matches) > 1:
            logger.warning(
                "Multiple IDA instances matched %s; using the first registered instance",
                resolved_path,
            )
        return matches[0] if matches else None

    def _register_session_locked(self, session: WorkerSession, resolved_path: str) -> None:
        self.sessions[session.session_id] = session
        for candidate in self._candidate_idb_paths(resolved_path):
            self.path_to_session[candidate] = session.session_id

    def _session_is_reachable(self, session: WorkerSession) -> bool:
        return bool(self._probe_session_health(session)["reachable"])

    def _session_is_usable(self, session: WorkerSession) -> bool:
        """True unless the session is provably gone; a busy worker stays usable.

        Quick timeouts so callers can verify liveness outside self._lock without
        stalling unnecessarily on a dead worker.
        """
        health = self._probe_session_health(
            session,
            tcp_timeout=WORKER_QUICK_TCP_TIMEOUT_SEC,
            rpc_timeout=WORKER_QUICK_RPC_TIMEOUT_SEC,
        )
        return self._health_state(health) != "dead"

    def _check_existing_path_session(self, resolved_path: str) -> WorkerSession | None:
        """Return a usable existing session for `resolved_path`, CAS-evicting dead entries."""
        path_key = self._path_key(resolved_path)
        with self._lock:
            existing_id = self.path_to_session.get(path_key)
            if existing_id is None:
                return None
            candidate = self.sessions.get(existing_id)
            if candidate is None:
                self.path_to_session.pop(path_key, None)
                return None

        if self._session_is_usable(candidate):
            with self._lock:
                if self.sessions.get(existing_id) is candidate:
                    candidate.last_accessed = datetime.now()
                    return candidate
                return None

        with self._lock:
            if self.sessions.get(existing_id) is candidate:
                self._unregister_session_locked(existing_id)
        return None

    def _concurrent_session_for_path(self, resolved: str) -> WorkerSession | None:
        """Session another thread registered for `resolved` while we opened.

        Two clients can now open the same binary at once; the loser's idb_open
        fails on the database lock. Return the winner rather than erroring —
        and never clean up working files that are now the winner's.
        """
        return self._check_existing_path_session(resolved)

    def _process_exited(self, session: WorkerSession) -> bool:
        process = session.process
        return process is not None and process.poll() is not None

    def _probe_session_health(
        self,
        session: WorkerSession,
        *,
        tcp_timeout: float | None = None,
        rpc_timeout: float | None = None,
    ) -> dict[str, Any]:
        """Classify a session as ok / busy / dead.

        `busy` is alive but not answering, i.e. mid tool call. Only `dead`
        justifies reaping.
        """
        result: dict[str, Any] = {
            "backend": session.backend,
            "process_alive": None,
            "tcp_connect": None,
            "rpc_ping": None,
            "reachable": False,
            "state": "dead",
            "failed_probe": None,
            "error": None,
        }

        if session.backend != "worker":
            alive = session.is_alive()
            result["process_alive"] = alive
            result["reachable"] = alive
            result["state"] = "ok" if alive else "dead"
            if not alive:
                result["failed_probe"] = "process"
                result["error"] = "instance is not responding"
            return result

        if self._process_exited(session):
            result["process_alive"] = False
            result["failed_probe"] = "process"
            result["error"] = "worker process is not running"
            return result
        # Adopted workers have no Popen handle, so liveness is unknown here.
        result["process_alive"] = True if session.process is not None else None

        def busy(probe: str, error: str) -> dict[str, Any]:
            result["failed_probe"] = probe
            result["error"] = error
            # A completed TCP handshake proves the listener is up, which is
            # all we have for adopted workers we hold no process handle for.
            alive = result["process_alive"] is True or result["tcp_connect"] is True
            result["state"] = "busy" if alive else "dead"
            return result

        try:
            with socket.create_connection(
                (session.host, session.port),
                timeout=tcp_timeout or WORKER_TCP_HEALTH_TIMEOUT_SEC,
            ):
                pass
        except Exception as e:
            logger.debug(
                "Worker session %s failed TCP health probe",
                session.session_id,
                exc_info=True,
            )
            result["tcp_connect"] = False
            return busy("tcp_connect", str(e))
        result["tcp_connect"] = True

        try:
            response = self._worker_rpc(
                session,
                {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                timeout=rpc_timeout or WORKER_RPC_HEALTH_TIMEOUT_SEC,
            )
        except Exception as e:
            logger.debug(
                "Worker session %s failed JSON-RPC ping health probe",
                session.session_id,
                exc_info=True,
            )
            result["rpc_ping"] = False
            return busy("rpc_ping", str(e))

        if "error" in response:
            result["rpc_ping"] = False
            return busy(
                "rpc_ping", response["error"].get("message", "JSON-RPC ping returned error")
            )

        result["rpc_ping"] = True
        result["reachable"] = True
        result["state"] = "ok"
        with self._lock:
            session.last_healthy_at = time.monotonic()
        return result

    @staticmethod
    def _health_state(health: dict[str, Any]) -> str:
        state = health.get("state")
        if state:
            return str(state)
        return "ok" if health.get("reachable") else "dead"

    def _probe_session_health_retrying(self, session: WorkerSession) -> dict[str, Any]:
        health = self._probe_session_health(session)
        for attempt in range(1, max(0, WORKER_HEALTH_RETRIES)):
            if self._health_state(health) != "busy":
                break
            time.sleep(WORKER_HEALTH_RETRY_BACKOFF_SEC * attempt)
            health = self._probe_session_health(session)
        health["state"] = self._health_state(health)
        return health

    def _record_health_state(self, session: WorkerSession, state: str) -> bool:
        """Track how long a live worker has been silent. Returns True if wedged."""
        with self._lock:
            if state != "busy":
                session.unresponsive_since = None
                return False
            now = time.monotonic()
            if session.unresponsive_since is None:
                session.unresponsive_since = now
            if WORKER_WEDGED_GRACE_SEC <= 0:
                return False
            return (now - session.unresponsive_since) >= WORKER_WEDGED_GRACE_SEC

    def _unregister_session_locked(self, session_id: str) -> WorkerSession | None:
        session = self.sessions.pop(session_id, None)
        stale_paths = [
            path_key
            for path_key, bound_session_id in self.path_to_session.items()
            if bound_session_id == session_id
        ]
        for path_key in stale_paths:
            self.path_to_session.pop(path_key, None)
        return session

    def _discard_opened_worker_session(self, worker: WorkerSession) -> None:
        # Race lost: we opened a worker but a competing thread already
        # registered another worker for the same path. The losing worker is
        # only known to us, so just terminate the process.
        self._terminate_worker(worker)

    def _make_gui_session(self, resolved_path: str, session_id: str, instance: dict[str, Any]) -> WorkerSession:
        idb_path = str(instance.get("idb_path") or resolved_path)
        filename = Path(idb_path).name or Path(resolved_path).name
        return WorkerSession(
            session_id=session_id,
            input_path=idb_path,
            filename=filename,
            metadata={"backend": "gui", "requested_path": resolved_path},
            host=str(instance.get("host") or "127.0.0.1"),
            port=int(instance.get("port") or 0),
            process=None,
            backend="gui",
            owned=False,
            pid=int(instance["pid"]) if instance.get("pid") is not None else None,
        )

    def _adopt_worker_instance(
        self,
        resolved_path: str,
        session_id: str,
        instance: dict[str, Any],
        *,
        start_gen: int | None = None,
    ) -> WorkerSession | None:
        """Register a session pointing at a persistent worker discovered via
        the registry. Returns None if the worker is no longer reachable."""
        worker_stub = WorkerSession(
            session_id=session_id,
            input_path=str(instance.get("idb_path") or resolved_path),
            filename=Path(str(instance.get("idb_path") or resolved_path)).name,
            host=str(instance.get("host") or "127.0.0.1"),
            port=int(instance.get("port") or 0),
            process=None,
            backend="worker",
            owned=False,
            pid=int(instance["pid"]) if instance.get("pid") is not None else None,
        )
        if not self._session_is_reachable(worker_stub):
            return None
        with self._lock:
            if start_gen is not None and self._shutdown_gen != start_gen:
                raise RuntimeError("Supervisor was shut down while adopting worker session")
            if session_id in self.sessions:
                raise ValueError(f"Session already exists: {session_id}")
            self._register_session_locked(worker_stub, resolved_path)
        logger.info(
            "Adopted persistent worker %s:%s for %s",
            worker_stub.host,
            worker_stub.port,
            resolved_path,
        )
        return worker_stub

    def _launch_gui_and_adopt(
        self,
        resolved_path: str,
        session_id: str,
        *,
        start_gen: int | None = None,
    ) -> WorkerSession:
        launched = _discovery.launch_gui_instance(resolved_path)
        if not launched.get("success"):
            raise RuntimeError(launched.get("error") or "Failed to launch GUI IDA process")
        if "host" not in launched or "port" not in launched:
            raise RuntimeError(
                launched.get("message") or "GUI IDA launched but did not register"
            )
        instance = {
            "host": launched["host"],
            "port": launched["port"],
            "pid": launched.get("pid"),
            "binary": launched.get("binary", Path(resolved_path).name),
            "idb_path": resolved_path,
        }
        path_key = self._path_key(resolved_path)
        while True:
            existing_session = self._check_existing_path_session(resolved_path)
            if existing_session is not None:
                return existing_session
            with self._lock:
                if start_gen is not None and self._shutdown_gen != start_gen:
                    raise RuntimeError("Supervisor was shut down while launching GUI session")
                if self.path_to_session.get(path_key) is not None:
                    continue
                if session_id in self.sessions:
                    raise ValueError(f"Session already exists: {session_id}")
                session = self._make_gui_session(resolved_path, session_id, instance)
                self._register_session_locked(session, resolved_path)
                logger.info(
                    "Launched and adopted GUI IDA %s:%s for %s",
                    session.host,
                    session.port,
                    resolved_path,
                )
                return session

    def open_session(
        self,
        input_path: str,
        *,
        mode: str = "prefer_headless",
        run_auto_analysis: bool = True,
        build_caches: bool = True,
        init_hexrays: bool = True,
        idle_ttl_sec: int = 600,
        session_id: str | None = None,
    ) -> WorkerSession:
        if mode not in IDB_OPEN_MODES:
            raise ValueError(
                f"Unknown mode: {mode!r}. Expected one of: {sorted(IDB_OPEN_MODES)}."
            )
        resolved = self._normalize_input_path(input_path)
        candidates = self._candidate_idb_paths(resolved)
        path_key = self._path_key(resolved)

        open_event: Event | None = None
        owned_keys: set[str] = set()
        start_gen = 0

        while True:
            existing_session = self._check_existing_path_session(resolved)
            if existing_session is not None:
                return existing_session

            wait_event: Event | None = None
            with self._lock:
                if self.path_to_session.get(path_key) is not None:
                    continue
                for key in candidates:
                    ev = self._opening_paths.get(key)
                    if ev is not None:
                        wait_event = ev
                        break
                if wait_event is None:
                    if session_id is None:
                        session_id = str(uuid.uuid4())[:8]
                    elif session_id in self.sessions:
                        raise ValueError(f"Session already exists: {session_id}")
                    open_event = Event()
                    for key in candidates:
                        self._opening_paths[key] = open_event
                    owned_keys = set(candidates)
                    start_gen = self._shutdown_gen
                    break

            wait_event.wait()

        try:
            if mode in ("prefer_gui", "force_gui"):
                gui_instance = self._find_instance_for_path(resolved, backend="gui")
                if gui_instance is not None:
                    session = self._make_gui_session(resolved, session_id, gui_instance)
                    with self._lock:
                        if self._shutdown_gen != start_gen:
                            raise RuntimeError("Supervisor was shut down while opening session")
                        if session_id in self.sessions:
                            raise ValueError(f"Session already exists: {session_id}")
                        self._register_session_locked(session, resolved)
                    logger.info(
                        "Using GUI IDA instance %s:%s for %s",
                        session.host,
                        session.port,
                        resolved,
                    )
                    return session
                if mode == "force_gui":
                    return self._launch_gui_and_adopt(
                        resolved, session_id, start_gen=start_gen
                    )
            else:
                # Headless modes never look at GUI instances. Try to attach
                # to a persistent idalib worker that already has this path
                # open (orphan from a previous supervisor).
                worker_instance = self._find_instance_for_path(resolved, backend="worker")
                if worker_instance is not None:
                    adopted = self._adopt_worker_instance(
                        resolved, session_id, worker_instance, start_gen=start_gen
                    )
                    if adopted is not None:
                        return adopted

            worker = self._allocate_worker()
            slot_reserved = True
            try:
                with self._lock:
                    if self._shutdown_gen != start_gen:
                        shutdown_before_open = True
                    else:
                        shutdown_before_open = False
                if shutdown_before_open:
                    self._terminate_worker(worker)
                    raise RuntimeError("Supervisor was shut down while opening session")

                open_timeout = (WORKER_OPEN_TIMEOUT_SEC or None) if run_auto_analysis else None
                preexisting_parts = self._existing_partial_database_parts(resolved)
                try:
                    opened = self.call_worker_tool(
                        worker,
                        "idb_open",
                        {
                            "input_path": resolved,
                            "run_auto_analysis": run_auto_analysis,
                            "build_caches": build_caches,
                            "init_hexrays": init_hexrays,
                            "idle_ttl_sec": idle_ttl_sec,
                            "preferred_session_id": session_id,
                        },
                        timeout=open_timeout,
                    )
                    if isinstance(opened, dict) and opened.get("error"):
                        raise RuntimeError(str(opened["error"]))
                except TimeoutError:
                    self._terminate_worker(worker)
                    winner = self._concurrent_session_for_path(resolved)
                    if winner is not None:
                        return winner
                    self._cleanup_partial_database(resolved, preserve=preexisting_parts)
                    raise RuntimeError(
                        f"idalib worker timed out after {open_timeout:.0f}s while opening and "
                        f"analyzing {resolved}. The binary may drive auto-analysis into an "
                        f"unbounded loop. Retry with run_auto_analysis=false (open without "
                        f"analysis and decompile on demand), or raise IDA_MCP_OPEN_TIMEOUT."
                    ) from None
                except Exception:
                    self._terminate_worker(worker)
                    winner = self._concurrent_session_for_path(resolved)
                    if winner is not None:
                        return winner
                    self._cleanup_partial_database(resolved, preserve=preexisting_parts)
                    raise

                worker_session = opened.get("session", {}) if isinstance(opened, dict) else {}
                session = WorkerSession(
                    session_id=session_id,
                    input_path=str(worker_session.get("input_path") or resolved),
                    filename=str(worker_session.get("filename") or Path(resolved).name),
                    is_analyzing=bool(worker_session.get("is_analyzing", False)),
                    metadata=dict(worker_session.get("metadata") or {}),
                    host=worker.host,
                    port=worker.port,
                    process=worker.process,
                    backend="worker",
                    owned=True,
                    pid=worker.process.pid if worker.process is not None else None,
                    last_warmup=opened.get("warmup") if isinstance(opened, dict) else None,
                )

                existing_session = None
                session_collision_error: Exception | None = None
                shutdown_aborted = False
                while True:
                    with self._lock:
                        if self._shutdown_gen != start_gen:
                            shutdown_aborted = True
                            break
                        existing_path_id = self.path_to_session.get(path_key)
                        existing_path_candidate = (
                            self.sessions.get(existing_path_id)
                            if existing_path_id is not None
                            else None
                        )
                        existing_id_candidate = self.sessions.get(session_id)
                        if (
                            existing_path_candidate is None
                            and existing_id_candidate is None
                        ):
                            if existing_path_id is not None:
                                self.path_to_session.pop(path_key, None)
                            self._register_session_locked(session, resolved)
                            if self._pending_worker_spawns > 0:
                                self._pending_worker_spawns -= 1
                            slot_reserved = False
                            return session

                    if existing_path_candidate is not None:
                        if self._session_is_usable(existing_path_candidate):
                            with self._lock:
                                if (
                                    self.sessions.get(existing_path_id)
                                    is existing_path_candidate
                                ):
                                    existing_path_candidate.last_accessed = datetime.now()
                                    existing_session = existing_path_candidate
                                    break
                            continue
                        with self._lock:
                            if (
                                self.sessions.get(existing_path_id)
                                is existing_path_candidate
                            ):
                                self._unregister_session_locked(existing_path_id)
                        continue

                    if existing_id_candidate is not None:
                        if self._session_is_usable(existing_id_candidate):
                            with self._lock:
                                if self.sessions.get(session_id) is existing_id_candidate:
                                    existing_id_candidate.last_accessed = datetime.now()
                                    session_collision_error = ValueError(
                                        f"Session already exists: {session_id}"
                                    )
                                    break
                            continue
                        with self._lock:
                            if self.sessions.get(session_id) is existing_id_candidate:
                                self._unregister_session_locked(session_id)
                        continue

                self._discard_opened_worker_session(worker)
                if shutdown_aborted:
                    raise RuntimeError("Supervisor was shut down while opening session")
                if session_collision_error is not None:
                    raise session_collision_error
                return existing_session
            finally:
                if slot_reserved:
                    self._release_worker_slot()
        finally:
            if open_event is not None:
                with self._lock:
                    for key in owned_keys:
                        if self._opening_paths.get(key) is open_event:
                            self._opening_paths.pop(key, None)
                open_event.set()

    def _resolve_gui_fallback_path(self, session: WorkerSession) -> str:
        candidates = [session.input_path]
        requested_path = session.metadata.get("requested_path")
        if isinstance(requested_path, str) and requested_path and requested_path not in candidates:
            candidates.append(requested_path)

        errors = []
        for candidate in candidates:
            try:
                return self._normalize_input_path(candidate)
            except FileNotFoundError as e:
                errors.append(str(e))

        raise FileNotFoundError(
            "Could not reopen GUI-backed session headlessly. Tried: "
            + ", ".join(candidates)
            + (f" ({'; '.join(errors)})" if errors else "")
        )

    def _reopen_gui_session_headless(self, session: WorkerSession) -> WorkerSession:
        logger.info(
            "GUI IDA backend for session %s is unavailable; reopening headless",
            session.session_id,
        )
        with self._lock:
            start_gen = self._shutdown_gen
        resolved = self._resolve_gui_fallback_path(session)
        worker = self._allocate_worker()
        slot_reserved = True
        try:
            with self._lock:
                shutdown_before_open = self._shutdown_gen != start_gen
            if shutdown_before_open:
                self._terminate_worker(worker)
                raise RuntimeError(
                    f"Supervisor was shut down while reopening session '{session.session_id}'"
                )

            preexisting_parts = self._existing_partial_database_parts(resolved)
            try:
                opened = self.call_worker_tool(
                    worker,
                    "idb_open",
                    {
                        "input_path": resolved,
                        "run_auto_analysis": False,
                        "build_caches": True,
                        "init_hexrays": True,
                        "preferred_session_id": session.session_id,
                    },
                )
                if isinstance(opened, dict) and opened.get("error"):
                    raise RuntimeError(str(opened["error"]))
            except Exception:
                self._terminate_worker(worker)
                self._cleanup_partial_database(resolved, preserve=preexisting_parts)
                raise

            worker_session = opened.get("session", {}) if isinstance(opened, dict) else {}
            replacement = WorkerSession(
                session_id=session.session_id,
                input_path=str(worker_session.get("input_path") or resolved),
                filename=str(worker_session.get("filename") or Path(resolved).name),
                is_analyzing=bool(worker_session.get("is_analyzing", False)),
                metadata={**session.metadata, **dict(worker_session.get("metadata") or {}), "fallback_from_gui": True},
                host=worker.host,
                port=worker.port,
                process=worker.process,
                backend="worker",
                owned=True,
                pid=worker.process.pid if worker.process is not None else None,
                last_warmup=opened.get("warmup") if isinstance(opened, dict) else None,
            )

            replacement_session: WorkerSession | None = None
            reopen_error: Exception | None = None
            while True:
                with self._lock:
                    if self._shutdown_gen != start_gen:
                        reopen_error = RuntimeError(
                            f"Session '{session.session_id}' was closed or replaced while reopening headlessly"
                        )
                        break
                    current = self.sessions.get(session.session_id)
                    if current is session:
                        self._register_session_locked(replacement, resolved)
                        if self._pending_worker_spawns > 0:
                            self._pending_worker_spawns -= 1
                        slot_reserved = False
                        return replacement

                if current is not None:
                    if self._session_is_usable(current):
                        with self._lock:
                            if self.sessions.get(session.session_id) is current:
                                current.last_accessed = datetime.now()
                                replacement_session = current
                                break
                        continue
                    with self._lock:
                        if self.sessions.get(session.session_id) is current:
                            self._unregister_session_locked(session.session_id)
                reopen_error = RuntimeError(
                    f"Session '{session.session_id}' was closed or replaced while reopening headlessly"
                )
                break

            self._discard_opened_worker_session(worker)
            if replacement_session is not None:
                return replacement_session
            if reopen_error is not None:
                raise reopen_error
            raise RuntimeError(f"Session '{session.session_id}' changed while reopening headlessly")
        finally:
            if slot_reserved:
                self._release_worker_slot()

    def resolve_session(self, database: str) -> WorkerSession:
        session = self.peek_session(database)
        # Fast path: reuse cached liveness state within TTL for live workers so
        # warm sessions avoid a redundant pre-call health probe on every RPC.
        with self._lock:
            last_healthy_at = session.last_healthy_at
        if (
            WORKER_HEALTH_CACHE_TTL_SEC > 0
            and last_healthy_at is not None
            and (time.monotonic() - last_healthy_at) < WORKER_HEALTH_CACHE_TTL_SEC
            and not self._process_exited(session)
        ):
            with self._lock:
                session.last_accessed = datetime.now()
            return session
        # Short timeouts: a busy worker is forwarded to anyway, so waiting
        # longer here only adds latency to every call.
        health = self._probe_session_health(
            session,
            tcp_timeout=WORKER_QUICK_TCP_TIMEOUT_SEC,
            rpc_timeout=WORKER_QUICK_RPC_TIMEOUT_SEC,
        )
        state = self._health_state(health)
        wedged = self._record_health_state(session, state)
        if state == "ok":
            with self._lock:
                session.last_healthy_at = time.monotonic()
                session.last_accessed = datetime.now()
            return session
        if state == "busy":
            if not wedged:
                # Mid tool call: let the request queue on the worker rather
                # than killing the analysis.
                logger.info(
                    "Worker session %s is busy (%s); forwarding anyway",
                    session.session_id,
                    health.get("failed_probe"),
                )
                with self._lock:
                    session.last_accessed = datetime.now()
                return session
            # Silent past the grace window: confirm with generous timeouts
            # before killing a process that may still be working.
            confirmed = self._probe_session_health_retrying(session)
            if self._health_state(confirmed) == "ok":
                self._record_health_state(session, "ok")
                with self._lock:
                    session.last_accessed = datetime.now()
                return session
            logger.warning(
                "Worker session %s unresponsive for over %.0fs; reaping",
                session.session_id,
                WORKER_WEDGED_GRACE_SEC,
            )
        if session.backend == "gui":
            return self._reopen_gui_session_headless(session)
        session_id = session.session_id
        with self._lock:
            current = self.sessions.get(session_id)
            if current is session:
                self._unregister_session_locked(session_id)
        self._terminate_worker(session)
        raise RuntimeError(f"Worker for session '{session_id}' is not reachable")

    def peek_session(self, database: str) -> WorkerSession:
        if not database:
            raise RuntimeError(_DATABASE_REQUIRED_ERROR)
        with self._lock:
            session = self.sessions.get(database)
            if session is None:
                raise RuntimeError(f"Session not found: {database}")
            session.last_accessed = datetime.now()
            return session

    def close_session(self, database: str, *, save: bool = True) -> IdalibCloseResult:
        """Save (optionally), unregister, and terminate a session's owned worker.

        Adopted GUI/worker instances (``owned`` is False) are detached rather
        than killed: they keep running so another supervisor can adopt them.
        """
        session = self.peek_session(database)
        saved: bool | None = None
        save_error: str | None = None
        if save and self._session_is_reachable(session):
            try:
                result = self.call_worker_tool(session, "idb_save")
                if isinstance(result, dict):
                    saved = bool(result.get("ok"))
                    if result.get("error"):
                        save_error = str(result["error"])
            except Exception as e:
                save_error = str(e)

        with self._lock:
            if self.sessions.get(database) is session:
                self._unregister_session_locked(database)
        self._terminate_worker(session)
        if saved and session.owned:
            # The worker is SIGTERM'd without a clean close_database(), so the
            # working files it unpacked stay behind; the save above already
            # rewrote the packed database.
            self._cleanup_partial_database(session.input_path)

        info: IdalibCloseResult = {
            "success": True,
            "session_id": database,
            "backend": session.backend,
            "owned": session.owned,
            "saved": saved,
            "message": f"Session closed: {session.filename} ({database})",
        }
        if save_error is not None:
            info["save_error"] = save_error
        return info

    def _session_list_entry(self, session: WorkerSession) -> IdalibSessionListInfo:
        """Listing must stay snappy, so probe with short timeouts only."""
        health = self._probe_session_health(
            session,
            tcp_timeout=WORKER_QUICK_TCP_TIMEOUT_SEC,
            rpc_timeout=WORKER_QUICK_RPC_TIMEOUT_SEC,
        )
        state = self._health_state(health)
        entry = session.to_list_dict(active=state != "dead")
        entry["busy"] = state == "busy"
        return entry

    def list_sessions(self) -> list[IdalibSessionListInfo]:
        with self._lock:
            sessions = list(self.sessions.values())
            adopted_path_keys = set(self.path_to_session)

        if len(sessions) <= 1:
            adopted = [self._session_list_entry(session) for session in sessions]
        else:
            with ThreadPoolExecutor(max_workers=min(len(sessions), 8)) as executor:
                adopted = list(executor.map(self._session_list_entry, sessions))

        unadopted: list[IdalibSessionListInfo] = []
        try:
            instances = _discovery.discover_instances()
        except Exception:
            logger.debug("discover_instances failed during list_sessions", exc_info=True)
            instances = []
        for inst in instances:
            idb_path = str(inst.get("idb_path") or "")
            if idb_path:
                try:
                    key = self._path_key(idb_path)
                except Exception:
                    key = os.path.normcase(idb_path)
                if key in adopted_path_keys:
                    continue
            # discover_instances() already probed all candidates concurrently
            # and filtered out unreachable instances.
            reachable = True
            backend = _discovered_instance_backend(inst)
            pid = int(inst["pid"]) if inst.get("pid") is not None else None
            unadopted.append(
                {
                    "session_id": "",
                    "input_path": idb_path,
                    "filename": Path(idb_path).name if idb_path else "",
                    "created_at": str(inst.get("started_at", "")),
                    "last_accessed": "",
                    "is_analyzing": False,
                    "metadata": {"backend": backend, "host": inst.get("host"), "port": inst.get("port")},
                    "is_active": reachable,
                    "backend": backend,
                    "owned": False,
                    "adopted": False,
                    "pid": pid,
                    "worker_pid": pid if backend == "worker" else None,
                }
            )
        return adopted + unadopted

    # ------------------------------------------------------------------
    # Schema/resource forwarding
    # ------------------------------------------------------------------

    def worker_tools(self) -> list[dict]:
        cache_key = tuple(sorted(getattr(self.mcp._enabled_extensions, "data", set())))
        with self._lock:
            cached = self._tools_cache.get(cache_key)
        if cached is not None:
            return json.loads(cached)
        timeout = WORKER_SCHEMA_TIMEOUT_SEC if WORKER_SCHEMA_TIMEOUT_SEC > 0 else None
        worker = self._schema_or_idle_worker(timeout=timeout)
        response = self._worker_rpc(
            worker,
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            timeout=timeout,
        )
        tools = response.get("result", {}).get("tools", [])
        filtered = [t for t in tools if t.get("name") not in IDB_MANAGEMENT_TOOLS]
        injected = [self._inject_database_arg(t) for t in filtered]
        cached = json.dumps(injected, separators=(",", ":"))
        with self._lock:
            self._tools_cache[cache_key] = cached
        return json.loads(cached)

    def _inject_database_arg(self, tool: dict) -> dict:
        tool = dict(tool)
        raw_schema = tool.get("inputSchema")
        schema = dict(raw_schema) if isinstance(raw_schema, dict) else {}
        schema.setdefault("type", "object")
        raw_props = schema.get("properties")
        props = dict(raw_props) if isinstance(raw_props, dict) else {}
        props.setdefault(_DATABASE_ARG, _DATABASE_ARG_SCHEMA)
        schema["properties"] = props
        raw_required = schema.get("required")
        required = list(raw_required) if isinstance(raw_required, list) else []
        if _DATABASE_ARG not in required:
            required.append(_DATABASE_ARG)
        schema["required"] = required
        schema["additionalProperties"] = False
        tool["inputSchema"] = schema
        return tool

    def worker_resources(self, method: str) -> list[dict]:
        with self._lock:
            cached = self._resources_cache.get(method)
        if cached is not None:
            return json.loads(cached)
        timeout = WORKER_SCHEMA_TIMEOUT_SEC if WORKER_SCHEMA_TIMEOUT_SEC > 0 else None
        worker = self._schema_or_idle_worker(timeout=timeout)
        response = self._worker_rpc(
            worker,
            {"jsonrpc": "2.0", "id": 1, "method": method},
            timeout=timeout,
        )
        key = "resources" if method == "resources/list" else "resourceTemplates"
        items = response.get("result", {}).get(key, [])
        cached = json.dumps(items, separators=(",", ":"))
        with self._lock:
            self._resources_cache[method] = cached
        return json.loads(cached)


mcp = McpServer("ida-pro-mcp")
supervisor: IdalibSupervisor | None = None
_original_dispatch = mcp.registry.dispatch


def _require_supervisor() -> IdalibSupervisor:
    if supervisor is None:
        raise RuntimeError("idalib supervisor not initialized")
    return supervisor


def _call_tool_result(result: Any, *, is_error: bool = False) -> dict:
    proto_version = getattr(mcp._protocol_version, "data", None) or getattr(
        mcp, "_stdio_protocol_version", None
    )
    return build_tool_call_envelope(
        result,
        protocol_version=proto_version,
        is_error=is_error,
    )


def _jsonrpc_result(
    request_id: Any, result: Any, *, is_notification: bool = False
) -> dict | None:
    if is_notification:
        return None
    return {"jsonrpc": "2.0", "result": result, "id": request_id}


def _jsonrpc_error(
    request_id: Any,
    code: int,
    message: str,
    *,
    data: Any = None,
    is_notification: bool = False,
) -> dict | None:
    if is_notification:
        return None
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "error": error, "id": request_id}


@mcp.tool
def idb_open(
    input_path: Annotated[str, "Path to the binary file to analyze"],
    mode: Annotated[
        str,
        "How to open: prefer_headless (default; idalib worker, ignore GUI), "
        "force_headless (idalib worker only, never adopt GUI), "
        "prefer_gui (adopt running GUI if present, else spawn worker), "
        "force_gui (adopt running GUI or launch a new IDA GUI process)."
    ] = "prefer_headless",
    run_auto_analysis: Annotated[bool, "Run automatic analysis on the binary"] = True,
    build_caches: Annotated[bool, "Build core caches after open"] = True,
    init_hexrays: Annotated[bool, "Initialize Hex-Rays decompiler after open"] = True,
    idle_ttl_sec: Annotated[
        int,
        "Minimum idle TTL in seconds before the headless worker self-exits.",
    ] = 600,
    preferred_session_id: Annotated[
        str, "Preferred session ID (auto-generated if empty). Ignored if the file is already open in a GUI or worker session."
    ] = "",
) -> IdalibOpenResult:
    """Open a binary and warm it up. Returns the existing session if the file is already open under the supervisor; otherwise creates one according to `mode`."""
    sup = _require_supervisor()
    try:
        session = sup.open_session(
            input_path,
            mode=mode,
            run_auto_analysis=run_auto_analysis,
            build_caches=build_caches,
            init_hexrays=init_hexrays,
            idle_ttl_sec=idle_ttl_sec,
            session_id=preferred_session_id or None,
        )
        return {
            "success": True,
            "session": session.to_dict(),
            "warmup": session.last_warmup,
            "message": f"Binary opened: {session.filename} ({session.session_id})",
        }
    except Exception as e:
        return ToolErrorResult({"error": str(e)})


@mcp.tool
def idb_list() -> IdalibListResult:
    """List adopted sessions and discovered GUI/worker instances not yet opened through idb_open."""
    sup = _require_supervisor()
    try:
        sessions = sup.list_sessions()
        return {"sessions": sessions, "count": len(sessions)}
    except Exception as e:
        return ToolErrorResult({"error": f"Failed to list sessions: {e}"})


@mcp.tool
def idb_close(
    database: Annotated[str, "Session ID returned by idb_open (see idb_list)."],
    save: Annotated[bool, "Save the database before closing"] = True,
) -> IdalibCloseResult:
    """
    Close a session: optionally save it, unregister it from the supervisor, and
    terminate its owned worker (freeing a worker slot). Adopted GUI/worker instances
    are detached, not killed.
    """
    sup = _require_supervisor()
    try:
        return sup.close_session(database, save=save)
    except Exception as e:
        return ToolErrorResult({"error": str(e)})


@mcp.resource("ida://databases")
def databases_resource() -> dict:
    """List open idalib worker databases."""
    sup = _require_supervisor()
    databases = sup.list_sessions()
    return {"databases": databases, "count": len(databases)}


def _handle_tools_list(request_obj: dict[str, Any]) -> dict[str, Any] | None:
    if "id" not in request_obj:
        return None
    sup = _require_supervisor()
    local_tools = mcp._mcp_tools_list().get("tools", [])
    try:
        worker_tools = sup.worker_tools()
    except Exception as e:
        logger.warning(
            "Worker tool discovery unavailable (%s); returning local supervisor tools only",
            e,
        )
        worker_tools = []
    return _jsonrpc_result(request_obj.get("id"), {"tools": worker_tools + local_tools})


def _busy_timeout_error_response(
    request_id: Any, database: str, *, is_notification: bool = False
) -> dict[str, Any] | None:
    return _jsonrpc_result(
        request_id,
        _call_tool_result(
            {
                "error": (
                    f"Worker for session '{database}' did not respond within "
                    f"{WORKER_CALL_TIMEOUT_SEC:.0f}s; it is still busy with an "
                    f"earlier call. The session is kept open — retry later or "
                    f"raise IDA_MCP_WORKER_CALL_TIMEOUT."
                ),
                "busy": True,
            },
            is_error=True,
        ),
        is_notification=is_notification,
    )


def _handle_tools_call(request_obj: dict[str, Any]) -> dict[str, Any] | None:
    sup = _require_supervisor()
    request_id = request_obj.get("id")
    is_notification = "id" not in request_obj
    params = request_obj.get("params")
    if not isinstance(params, dict):
        return _jsonrpc_error(
            request_id,
            -32602,
            "Invalid params: tools/call params must be a JSON object",
            is_notification=is_notification,
        )

    tool_name = params.get("name", "")
    if not isinstance(tool_name, str) or not tool_name:
        return _jsonrpc_error(
            request_id,
            -32602,
            "Invalid params: 'name' must be a non-empty string",
            is_notification=is_notification,
        )

    if tool_name in IDB_MANAGEMENT_TOOLS:
        return _original_dispatch(request_obj)

    raw_arguments = params.get("arguments")
    if raw_arguments is not None and not isinstance(raw_arguments, dict):
        return _jsonrpc_error(
            request_id,
            -32602,
            "Invalid params: 'arguments' must be a JSON object",
            is_notification=is_notification,
        )
    if isinstance(raw_arguments, dict):
        database = raw_arguments.get(_DATABASE_ARG)
        arguments = {k: v for k, v in raw_arguments.items() if k != _DATABASE_ARG}
    else:
        database = None
        arguments = {}
    if not isinstance(database, str) or not database:
        return _jsonrpc_error(
            request_id,
            -32602,
            _DATABASE_REQUIRED_ERROR,
            is_notification=is_notification,
        )
    try:
        session = sup.peek_session(database)
        if session.backend == "worker" and sup._process_exited(session):
            with sup._lock:
                session.last_healthy_at = None
            session = sup.resolve_session(database)
    except Exception as e:
        return _jsonrpc_result(
            request_id,
            _call_tool_result({"error": str(e)}, is_error=True),
            is_notification=is_notification,
        )

    forwarded_params = dict(params)
    forwarded_params["arguments"] = arguments
    forwarded = dict(request_obj)
    forwarded["params"] = forwarded_params

    timeout = WORKER_CALL_TIMEOUT_SEC or None
    try:
        result = sup._worker_rpc(session, forwarded, timeout=timeout)
        sup._remember_output_owner(result, session.session_id)
        with sup._lock:
            session.unresponsive_since = None
            session.last_healthy_at = time.monotonic()
            session.last_accessed = datetime.now()
        return None if is_notification else result
    except socket.timeout:
        with sup._lock:
            wedged = sup._record_health_state(session, "busy")
            if wedged:
                session.last_healthy_at = None
        if wedged:
            try:
                sup.resolve_session(database)
            except Exception as e:
                return _jsonrpc_result(
                    request_id,
                    _call_tool_result({"error": str(e)}, is_error=True),
                    is_notification=is_notification,
                )
        return _busy_timeout_error_response(
            request_id, database, is_notification=is_notification
        )
    except (ConnectionError, OSError, http.client.HTTPException) as transport_err:
        with sup._lock:
            session.last_healthy_at = None
        try:
            replacement = sup.resolve_session(database)
        except Exception as e:
            return _jsonrpc_result(
                request_id,
                _call_tool_result({"error": str(e)}, is_error=True),
                is_notification=is_notification,
            )
        if replacement is not session and isinstance(transport_err, _WorkerConnectError):
            try:
                result = sup._worker_rpc(replacement, forwarded, timeout=timeout)
                sup._remember_output_owner(result, replacement.session_id)
                with sup._lock:
                    replacement.unresponsive_since = None
                    replacement.last_healthy_at = time.monotonic()
                    replacement.last_accessed = datetime.now()
                return None if is_notification else result
            except socket.timeout:
                with sup._lock:
                    sup._record_health_state(replacement, "busy")
                return _busy_timeout_error_response(
                    request_id, database, is_notification=is_notification
                )
            except Exception as retry_err:
                return _jsonrpc_result(
                    request_id,
                    _call_tool_result({"error": str(retry_err)}, is_error=True),
                    is_notification=is_notification,
                )
        return _jsonrpc_result(
            request_id,
            _call_tool_result({"error": str(transport_err)}, is_error=True),
            is_notification=is_notification,
        )
    except Exception as e:
        return _jsonrpc_result(
            request_id,
            _call_tool_result({"error": str(e)}, is_error=True),
            is_notification=is_notification,
        )


def _append_database_query(uri: str, database_expr: str) -> str:
    sep = "&" if "?" in uri else "?"
    return f"{uri}{sep}database={database_expr}"


def _scope_worker_uri_template(uri: str) -> str:
    if "{database}" in uri or "database=" in uri:
        return uri
    return _append_database_query(uri, "{database}")


def _parse_worker_resource_uri(uri: str) -> tuple[str | None, str | None]:
    """Parse a supervisor resource URI into (database_id | None, worker_uri | None).

    Supports:
    - ``ida://idb/metadata?database=<session_id>``
    - ``ida://struct/Foo?database=<session_id>``
    - ``ida://db/<session_id>/idb/metadata``
    - Unscoped worker URIs such as ``ida://idb/metadata`` (database=None)
    Returns ``(None, None)`` if the URI is not a valid ``ida://`` URI.
    """
    parsed = urlparse(uri)
    if parsed.scheme != "ida":
        return None, None

    database: str | None = None
    remaining_query: list[tuple[str, str]] = []
    if parsed.query:
        for key, value in parse_qsl(parsed.query, keep_blank_values=True):
            if key == "database" and database is None:
                database = value
            else:
                remaining_query.append((key, value))

    netloc = parsed.netloc
    path = parsed.path
    if netloc == "db":
        parts = path.lstrip("/").split("/", 2)
        if len(parts) < 2 or not parts[0] or not parts[1]:
            return None, None
        path_db = unquote(parts[0])
        if database is None:
            database = path_db
        netloc = parts[1]
        path = f"/{parts[2]}" if len(parts) == 3 else ""

    if not netloc:
        return None, None

    worker_uri = urlunparse(
        (
            parsed.scheme,
            netloc,
            path,
            parsed.params,
            urlencode(remaining_query) if remaining_query else "",
            parsed.fragment,
        )
    )
    return database, worker_uri


def _handle_resources_list(request_obj: dict[str, Any]) -> dict[str, Any] | None:
    if "id" not in request_obj:
        return None
    sup = _require_supervisor()
    local = mcp._mcp_resources_list().get("resources", [])
    with sup._lock:
        session_ids = list(sup.sessions.keys())
    scoped_worker: list[dict[str, Any]] = []
    if session_ids:
        try:
            worker = sup.worker_resources("resources/list")
        except Exception as e:
            logger.warning(
                "Worker resource discovery unavailable (%s); returning local supervisor resources only",
                e,
            )
            worker = []
        for session_id in session_ids:
            encoded_db = quote(session_id, safe="")
            for res in worker:
                if not isinstance(res, dict):
                    continue
                uri = res.get("uri")
                if not isinstance(uri, str) or not uri:
                    continue
                entry = dict(res)
                entry["uri"] = _append_database_query(uri, encoded_db)
                scoped_worker.append(entry)
    return _jsonrpc_result(request_obj.get("id"), {"resources": local + scoped_worker})


def _handle_resource_templates_list(request_obj: dict[str, Any]) -> dict[str, Any] | None:
    if "id" not in request_obj:
        return None
    sup = _require_supervisor()
    local = mcp._mcp_resource_templates_list().get("resourceTemplates", [])
    scoped_templates: list[dict[str, Any]] = []
    try:
        worker_static = sup.worker_resources("resources/list")
    except Exception as e:
        logger.warning(
            "Worker resource discovery unavailable (%s); skipping static worker resource templates",
            e,
        )
        worker_static = []
    for res in worker_static:
        if not isinstance(res, dict):
            continue
        uri = res.get("uri")
        if not isinstance(uri, str) or not uri:
            continue
        entry = dict(res)
        entry.pop("uri", None)
        entry["uriTemplate"] = _scope_worker_uri_template(uri)
        scoped_templates.append(entry)

    try:
        worker_templates = sup.worker_resources("resources/templates/list")
    except Exception as e:
        logger.warning(
            "Worker resource template discovery unavailable (%s); returning available templates only",
            e,
        )
        worker_templates = []
    for tmpl in worker_templates:
        if not isinstance(tmpl, dict):
            continue
        uri_template = tmpl.get("uriTemplate")
        if not isinstance(uri_template, str) or not uri_template:
            continue
        entry = dict(tmpl)
        entry["uriTemplate"] = _scope_worker_uri_template(uri_template)
        scoped_templates.append(entry)

    return _jsonrpc_result(
        request_obj.get("id"), {"resourceTemplates": local + scoped_templates}
    )


def _handle_resources_read(request_obj: dict[str, Any]) -> dict[str, Any] | None:
    request_id = request_obj.get("id")
    is_notification = "id" not in request_obj
    params = request_obj.get("params")
    if not isinstance(params, dict):
        return _jsonrpc_error(
            request_id,
            -32602,
            "Invalid params: resources/read params must be a JSON object",
            is_notification=is_notification,
        )
    uri = params.get("uri")
    if not isinstance(uri, str) or not uri:
        return _jsonrpc_error(
            request_id,
            -32602,
            "Invalid params: 'uri' must be a non-empty string",
            is_notification=is_notification,
        )
    if uri == "ida://databases":
        return _original_dispatch(request_obj)

    sup = supervisor
    if sup is None:
        return _jsonrpc_error(
            request_id,
            -32002,
            f"idalib supervisor not initialized for resource '{uri}'",
            data={"uri": uri},
            is_notification=is_notification,
        )
    database, worker_uri = _parse_worker_resource_uri(uri)
    if worker_uri is None or (database is not None and not database):
        return _jsonrpc_error(
            request_id,
            -32002,
            f"Resource not found: {uri}",
            data={"uri": uri},
            is_notification=is_notification,
        )

    if database is not None:
        target_db = database
    else:
        with sup._lock:
            open_ids = list(sup.sessions.keys())
        if len(open_ids) == 1:
            target_db = open_ids[0]
        elif not open_ids:
            return _jsonrpc_error(
                request_id,
                -32002,
                f"No open database session available for resource '{uri}'. "
                "Open a binary with idb_open first.",
                data={"uri": uri},
                is_notification=is_notification,
            )
        else:
            return _jsonrpc_error(
                request_id,
                -32002,
                f"Multiple database sessions are open ({', '.join(sorted(open_ids))}). "
                f"Specify ?database=<session_id> in '{uri}'.",
                data={"uri": uri},
                is_notification=is_notification,
            )

    try:
        session = sup.peek_session(target_db)
        if session.backend == "worker" and sup._process_exited(session):
            with sup._lock:
                session.last_healthy_at = None
            session = sup.resolve_session(target_db)
    except Exception as e:
        return _jsonrpc_error(
            request_id,
            -32002,
            str(e),
            data={"uri": uri},
            is_notification=is_notification,
        )

    forwarded_params = dict(params)
    forwarded_params["uri"] = worker_uri
    forwarded = dict(request_obj)
    forwarded["params"] = forwarded_params

    timeout = WORKER_CALL_TIMEOUT_SEC or None
    try:
        result = sup._worker_rpc(session, forwarded, timeout=timeout)
        with sup._lock:
            session.unresponsive_since = None
            session.last_healthy_at = time.monotonic()
            session.last_accessed = datetime.now()
    except socket.timeout:
        with sup._lock:
            sup._record_health_state(session, "busy")
        return _jsonrpc_error(
            request_id,
            -32002,
            f"Worker for session '{target_db}' timed out reading resource '{uri}'",
            data={"uri": uri},
            is_notification=is_notification,
        )
    except (ConnectionError, OSError, http.client.HTTPException) as transport_err:
        with sup._lock:
            session.last_healthy_at = None
        return _jsonrpc_error(
            request_id,
            -32002,
            f"Failed to read resource '{uri}' from session '{target_db}': {transport_err}",
            data={"uri": uri},
            is_notification=is_notification,
        )
    except Exception as e:
        return _jsonrpc_error(
            request_id,
            -32002,
            f"Failed to read resource '{uri}' from session '{target_db}': {e}",
            data={"uri": uri},
            is_notification=is_notification,
        )

    if is_notification:
        return None
    if isinstance(result, dict):
        if "result" in result and isinstance(result["result"], dict):
            contents = result["result"].get("contents")
            if isinstance(contents, list):
                for item in contents:
                    if isinstance(item, dict) and item.get("uri") == worker_uri:
                        item["uri"] = uri
        elif "error" in result and isinstance(result["error"], dict):
            err = result["error"]
            if err.get("code") == -32002:
                err_data = err.get("data")
                if isinstance(err_data, dict):
                    err_data["uri"] = uri
                else:
                    err["data"] = {"uri": uri}
    return result


def dispatch_supervisor(request: dict | str | bytes | bytearray) -> dict | None:
    if not isinstance(request, dict):
        try:
            request_obj = json.loads(request)
        except Exception:
            return _original_dispatch(request)
    else:
        request_obj = request

    if (
        not isinstance(request_obj, dict)
        or request_obj.get("jsonrpc") != "2.0"
        or not isinstance(request_obj.get("method"), str)
    ):
        return _original_dispatch(request)

    method = request_obj["method"]
    if method == "notifications/cancelled":
        _original_dispatch(request_obj)
        if supervisor is not None:
            supervisor.forward_cancellation(request_obj)
        return None
    if method in {"initialize", "ping"} or method.startswith("notifications/"):
        return _original_dispatch(request_obj)
    if method == "tools/list":
        return _handle_tools_list(request_obj)
    if method == "tools/call":
        return _handle_tools_call(request_obj)
    if method == "resources/list":
        return _handle_resources_list(request_obj)
    if method == "resources/templates/list":
        return _handle_resource_templates_list(request_obj)
    if method == "resources/read":
        return _handle_resources_read(request_obj)
    if method in {"prompts/list", "prompts/get"}:
        return _original_dispatch(request_obj)

    return _original_dispatch(request_obj)


class SupervisorHttpRequestHandler(McpHttpRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        match = _OUTPUT_PATH_RE.match(parsed.path)
        if match:
            if not self._check_api_request():
                return
            sup = supervisor
            if sup is None:
                self.send_error(503, "Supervisor not initialized")
                return
            output_id = match.group(1)
            try:
                proxied = sup.proxy_output_download(parsed.path, output_id=output_id)
            except Exception as e:
                self.send_error(502, f"Failed to proxy output download: {e}")
                return
            if proxied is None:
                self.send_error(404, f"Output not found: {output_id}")
                return

            status, _, response_headers, body = proxied
            self.send_response(status)
            for header, value in response_headers:
                header_lower = header.lower()
                if (
                    header_lower in _PROXY_SKIP_RESPONSE_HEADERS
                    or header_lower.startswith("access-control-")
                ):
                    continue
                self.send_header(header, value)
            self.send_header("Content-Length", str(len(body)))
            self.send_cors_headers()
            self.end_headers()
            self.wfile.write(body)
            return
        super().do_GET()


def main() -> None:
    parser = argparse.ArgumentParser(description="MCP supervisor for IDA Pro via idalib")
    parser.add_argument("--verbose", "-v", action="store_true", help="Show debug messages")
    parser.add_argument("--stdio", action="store_true", help="Serve MCP over stdio instead of HTTP")
    parser.add_argument("--host", type=str, default="127.0.0.1", help="HTTP host, default: 127.0.0.1")
    parser.add_argument("--port", type=int, default=8745, help="HTTP port, default: 8745")
    parser.add_argument("--unsafe", action="store_true", help="Enable unsafe worker tools (DANGEROUS)")
    parser.add_argument(
        "--profile",
        type=Path,
        default=None,
        metavar="PATH",
        help="Restrict worker tools to names listed in a profile file.",
    )
    parser.add_argument(
        "--max-workers",
        type=int,
        default=_env_int("IDA_MCP_MAX_WORKERS", 4),
        help="Maximum simultaneous idalib worker databases (0 = unlimited, default: 4).",
    )
    parser.add_argument("input_path", type=Path, nargs="?", help="Optional binary to open on startup.")
    args = parser.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO)

    worker_args: list[str] = []
    if args.verbose:
        worker_args.append("--verbose")
    if args.unsafe:
        worker_args.append("--unsafe")
    if args.profile is not None:
        worker_args.extend(["--profile", str(args.profile)])

    global supervisor
    supervisor = IdalibSupervisor(
        mcp,
        max_workers=args.max_workers,
        worker_args=worker_args,
    )
    mcp.registry.dispatch = dispatch_supervisor

    if args.input_path is not None:
        try:
            supervisor.open_session(str(args.input_path))
        except Exception as e:
            raise SystemExit(f"Failed to open initial binary: {e}")

    def cleanup_and_exit(signum, frame):
        logger.info("Shutting down idalib supervisor...")
        if supervisor is not None:
            supervisor.shutdown()
        raise SystemExit(0)

    signal.signal(signal.SIGINT, cleanup_and_exit)
    signal.signal(signal.SIGTERM, cleanup_and_exit)

    try:
        if args.stdio:
            mcp.stdio()
        else:
            # Threaded: a call to one busy worker must not block requests
            # aimed at a different, idle one.
            mcp.serve(
                host=args.host,
                port=args.port,
                background=False,
                threaded=True,
                request_handler=SupervisorHttpRequestHandler,
            )
    finally:
        if supervisor is not None:
            supervisor.shutdown()


if __name__ == "__main__":
    main()
