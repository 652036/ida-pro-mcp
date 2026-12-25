"""idalib supervisor tests that do not require IDA/idalib."""

import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Barrier, Event, Thread

import pytest

from ida_pro_mcp import idalib_supervisor as supmod


class _FakeProcess:
    pid = 12345
    returncode = None

    def poll(self):
        return self.returncode

    def terminate(self):
        self.returncode = 0

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        self.returncode = -9


class _DeadProcess(_FakeProcess):
    returncode = 1


class _FakeSupervisor(supmod.IdalibSupervisor):
    def __init__(self):
        super().__init__(supmod.McpServer("test"), max_workers=4)
        self.forwarded: list[dict] = []
        self.opened: list[tuple[str, dict]] = []
        self.tool_calls: list[tuple[str, dict | None]] = []

    def _spawn_worker(self):
        return supmod.WorkerSession(
            session_id="__schema__",
            input_path="",
            filename="",
            host="127.0.0.1",
            port=1,
            process=_FakeProcess(),
        )

    def _worker_rpc(self, worker, payload, *, timeout=None):
        method = payload.get("method")
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": payload.get("id"),
                "result": {
                    "tools": [
                        {
                            "name": "decompile",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"addr": {"type": "string"}},
                                "required": ["addr"],
                            },
                        },
                        {"name": "idb_open", "inputSchema": {"type": "object"}},
                    ]
                },
            }
        if method == "resources/list":
            return {"jsonrpc": "2.0", "id": payload.get("id"), "result": {"resources": []}}
        if method == "resources/templates/list":
            return {"jsonrpc": "2.0", "id": payload.get("id"), "result": {"resourceTemplates": []}}
        self.forwarded.append(payload)
        return {"jsonrpc": "2.0", "id": payload.get("id"), "result": {"ok": True}}

    def call_worker_tool(self, worker, name, arguments=None, *, timeout=None):
        self.tool_calls.append((name, arguments))
        if name == "idb_open":
            assert arguments is not None
            self.opened.append((name, arguments))
            warmup = None
            if arguments.get("build_caches") or arguments.get("init_hexrays"):
                warmup = {"ok": True, "steps": [], "health": {"status": "ok"}}
            return {
                "success": True,
                "session": {
                    "session_id": arguments["preferred_session_id"],
                    "input_path": arguments["input_path"],
                    "filename": Path(arguments["input_path"]).name,
                    "created_at": "now",
                    "last_accessed": "now",
                    "is_analyzing": False,
                    "metadata": {},
                },
                "warmup": warmup,
            }
        return {"ok": True, "error": None}

    def _session_is_reachable(self, session):
        return session.is_alive()

    def _probe_session_health(self, session, *, tcp_timeout=None, rpc_timeout=None):
        reachable = self._session_is_reachable(session)
        return {
            "backend": session.backend,
            "process_alive": session.is_alive(),
            "tcp_connect": reachable if session.backend == "worker" else None,
            "rpc_ping": reachable if session.backend == "worker" else None,
            "reachable": reachable,
            "state": "ok" if reachable else "dead",
            "failed_probe": None if reachable else "tcp_connect",
            "error": None if reachable else "unreachable",
        }


def _patch_discovery(*, instances, probe):
    old_discover = supmod._discovery.discover_instances
    old_probe = supmod._discovery.probe_instance
    supmod._discovery.discover_instances = lambda: instances
    supmod._discovery.probe_instance = lambda *_args, **_kwargs: probe

    def restore():
        supmod._discovery.discover_instances = old_discover
        supmod._discovery.probe_instance = old_probe

    return restore


def test_supervisor_import_does_not_import_ida_modules():
    assert "idapro" not in sys.modules
    assert "idaapi" not in sys.modules


def test_worker_rpc_default_has_no_socket_timeout(monkeypatch):
    class _FakeResponse:
        status = 200
        reason = "OK"

        def read(self):
            return b'{"jsonrpc":"2.0","result":{"ok":true},"id":1}'

    class _FakeConnection:
        instances = []

        def __init__(self, host, port, timeout=None):
            self.host = host
            self.port = port
            self.timeout = timeout
            type(self).instances.append(self)

        def request(self, method, path, body, headers):
            pass

        def getresponse(self):
            return _FakeResponse()

        def close(self):
            pass

    monkeypatch.setattr(supmod.http.client, "HTTPConnection", _FakeConnection)
    sup = supmod.IdalibSupervisor(supmod.McpServer("test"))
    worker = supmod.WorkerSession(
        session_id="worker",
        input_path="",
        filename="",
        host="127.0.0.1",
        port=12345,
        process=_FakeProcess(),
    )

    sup._worker_rpc(worker, {"jsonrpc": "2.0", "id": 1, "method": "ping"})
    sup._worker_rpc(worker, {"jsonrpc": "2.0", "id": 2, "method": "ping"}, timeout=2.0)

    assert _FakeConnection.instances[0].timeout is None
    assert _FakeConnection.instances[1].timeout == 2.0


def test_cleanup_partial_database_removes_only_new_parts(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"sample")
    existing = Path(str(sample) + ".id0")
    existing.write_bytes(b"existing database state")
    packed = Path(str(sample) + ".i64")
    packed.write_bytes(b"packed database")

    preserved = supmod.IdalibSupervisor._existing_partial_database_parts(str(sample))
    new_id1 = Path(str(sample) + ".id1")
    new_id1.write_bytes(b"incomplete")
    new_nam = Path(str(sample) + ".nam")
    new_nam.write_bytes(b"incomplete")

    supmod.IdalibSupervisor._cleanup_partial_database(
        str(sample),
        preserve=preserved,
    )

    assert existing.read_bytes() == b"existing database state"
    assert not new_id1.exists()
    assert not new_nam.exists()
    assert packed.read_bytes() == b"packed database"


def test_open_session_cleans_new_parts_after_worker_failure(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"sample")
    existing = Path(str(sample) + ".id0")
    existing.write_bytes(b"existing database state")
    packed = Path(str(sample) + ".i64")
    packed.write_bytes(b"packed database")

    class _FailingSupervisor(_FakeSupervisor):
        def call_worker_tool(self, worker, name, arguments=None, *, timeout=None):
            assert arguments is not None
            Path(arguments["input_path"] + ".id1").write_bytes(b"incomplete")
            raise ConnectionResetError(10054, "worker reset")

    sup = _FailingSupervisor()
    with pytest.raises(ConnectionResetError):
        sup.open_session(
            str(sample),
            mode="force_headless",
            run_auto_analysis=False,
            build_caches=False,
            init_hexrays=False,
        )

    assert existing.read_bytes() == b"existing database state"
    assert not Path(str(sample) + ".id1").exists()
    assert packed.read_bytes() == b"packed database"


def test_failed_gui_fallback_cleans_new_parts_after_worker_failure(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"sample")
    existing = Path(str(sample) + ".id0")
    existing.write_bytes(b"existing database state")

    class _FailingSupervisor(_FakeSupervisor):
        def call_worker_tool(self, worker, name, arguments=None, *, timeout=None):
            assert arguments is not None
            Path(arguments["input_path"] + ".id1").write_bytes(b"incomplete")
            raise ConnectionResetError(10054, "worker reset")

    gui_session = supmod.WorkerSession(
        session_id="gui",
        input_path=str(sample),
        filename=sample.name,
        backend="gui",
        owned=False,
    )
    sup = _FailingSupervisor()
    with pytest.raises(ConnectionResetError):
        sup._reopen_gui_session_headless(gui_session)

    assert existing.read_bytes() == b"existing database state"
    assert not Path(str(sample) + ".id1").exists()


def test_worker_tools_inject_database_and_filter_management_tools():
    sup = _FakeSupervisor()
    tools = sup.worker_tools()
    names = [tool["name"] for tool in tools]
    assert names == ["decompile"]
    schema = tools[0]["inputSchema"]
    assert "database" in schema["properties"]
    assert "database" in schema.get("required", [])


def test_inject_database_arg_marks_required():
    sup = _FakeSupervisor()
    injected = sup._inject_database_arg(
        {
            "name": "decompile",
            "inputSchema": {
                "type": "object",
                "properties": {"addr": {"type": "string"}},
                "required": ["addr"],
            },
        }
    )
    schema = injected["inputSchema"]
    assert "database" in schema["properties"]
    assert "database" in schema["required"]


def test_inject_database_arg_is_idempotent_in_required_list():
    sup = _FakeSupervisor()
    injected = sup._inject_database_arg(
        {
            "name": "decompile",
            "inputSchema": {
                "type": "object",
                "properties": {"addr": {"type": "string"}},
                "required": ["addr", "database"],
            },
        }
    )
    required = injected["inputSchema"]["required"]
    assert required.count("database") == 1


def test_handle_tools_call_errors_when_database_missing():
    old_supervisor = supmod.supervisor
    supmod.supervisor = _FakeSupervisor()
    try:
        result = supmod._handle_tools_call(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "decompile", "arguments": {"addr": "0x1000"}},
            }
        )
        assert result is not None
        assert "error" in result
        assert result["error"]["code"] == -32602
        assert "database is required" in result["error"]["message"]
        assert not supmod.supervisor.forwarded
    finally:
        supmod.supervisor = old_supervisor


def test_handle_tools_call_errors_when_database_empty():
    old_supervisor = supmod.supervisor
    supmod.supervisor = _FakeSupervisor()
    try:
        result = supmod._handle_tools_call(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "decompile",
                    "arguments": {"addr": "0x1000", "database": ""},
                },
            }
        )
        assert result is not None
        assert "error" in result
        assert result["error"]["code"] == -32602
        assert "database is required" in result["error"]["message"]
    finally:
        supmod.supervisor = old_supervisor


def test_open_session_rejects_unknown_mode(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    sup = _FakeSupervisor()
    try:
        sup.open_session(str(sample), session_id="sample", mode="bogus")
    except ValueError as e:
        assert "Unknown mode" in str(e)
    else:
        raise AssertionError("expected ValueError for unknown mode")


def test_open_session_prefer_headless_skips_gui_discovery(tmp_path):
    sample = tmp_path / "sample.bin"
    idb = tmp_path / "sample.bin.i64"
    sample.write_bytes(b"x")
    idb.write_bytes(b"idb")
    restore = _patch_discovery(
        instances=[
            {
                "host": "127.0.0.1",
                "port": 31337,
                "pid": 999,
                "binary": "sample.bin",
                "idb_path": str(idb),
                "started_at": "now",
            }
        ],
        probe=True,
    )
    try:
        sup = _FakeSupervisor()
        session = sup.open_session(str(sample), session_id="sample", mode="prefer_headless")
        assert session.backend == "worker"
        assert sup.opened, "expected the worker to be invoked despite a running GUI"
    finally:
        restore()


def test_open_session_force_headless_ignores_running_gui(tmp_path):
    sample = tmp_path / "sample.bin"
    idb = tmp_path / "sample.bin.i64"
    sample.write_bytes(b"x")
    idb.write_bytes(b"idb")
    restore = _patch_discovery(
        instances=[
            {
                "host": "127.0.0.1",
                "port": 31337,
                "pid": 999,
                "binary": "sample.bin",
                "idb_path": str(idb),
                "started_at": "now",
            }
        ],
        probe=True,
    )
    try:
        sup = _FakeSupervisor()
        session = sup.open_session(str(sample), session_id="sample", mode="force_headless")
        assert session.backend == "worker"
    finally:
        restore()


def test_open_session_force_gui_launches_when_no_gui_found(tmp_path, monkeypatch):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    restore = _patch_discovery(instances=[], probe=False)
    calls = []

    def fake_launch(file_path, **kwargs):
        calls.append(file_path)
        return {
            "success": True,
            "host": "127.0.0.1",
            "port": 31337,
            "pid": 4242,
            "binary": "sample.bin",
        }

    monkeypatch.setattr(supmod._discovery, "launch_gui_instance", fake_launch)
    try:
        sup = _FakeSupervisor()
        session = sup.open_session(str(sample), session_id="gui", mode="force_gui")
        assert session.backend == "gui"
        assert session.port == 31337
        assert calls == [str(sample.resolve())] or calls == [str(sample)]
    finally:
        restore()


def test_idb_list_includes_unadopted_gui_instances(tmp_path, monkeypatch):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    sup = _FakeSupervisor()
    sup.open_session(str(sample), session_id="sample")

    extra_idb = tmp_path / "other.bin.i64"
    extra_idb.write_bytes(b"idb")
    monkeypatch.setattr(
        supmod._discovery,
        "discover_instances",
        lambda: [
            {
                "host": "127.0.0.1",
                "port": 31337,
                "pid": 1234,
                "binary": "other.bin",
                "idb_path": str(extra_idb),
                "started_at": "now",
            }
        ],
    )
    monkeypatch.setattr(supmod._discovery, "probe_instance", lambda *_args, **_kwargs: True)

    listed = sup.list_sessions()
    by_id = {entry["session_id"]: entry for entry in listed}
    assert "sample" in by_id and by_id["sample"]["adopted"] is True
    unadopted = [entry for entry in listed if not entry["adopted"]]
    assert len(unadopted) == 1
    assert unadopted[0]["backend"] == "gui"
    assert unadopted[0]["input_path"] == str(extra_idb)
    assert unadopted[0]["pid"] == 1234


def test_idb_list_reports_unadopted_worker_instances_as_workers(tmp_path, monkeypatch):
    extra_idb = tmp_path / "worker.bin"
    extra_idb.write_bytes(b"idb")
    monkeypatch.setattr(
        supmod._discovery,
        "discover_instances",
        lambda: [
            {
                "host": "127.0.0.1",
                "port": 31338,
                "pid": 4321,
                "binary": "worker.bin",
                "idb_path": str(extra_idb),
                "started_at": "now",
                "backend": "worker",
            }
        ],
    )
    monkeypatch.setattr(supmod._discovery, "probe_instance", lambda *_args, **_kwargs: True)

    listed = _FakeSupervisor().list_sessions()

    assert len(listed) == 1
    assert listed[0]["backend"] == "worker"
    assert listed[0]["metadata"]["backend"] == "worker"
    assert listed[0]["worker_pid"] == 4321
    assert listed[0]["adopted"] is False


def test_prefer_headless_adopts_only_registered_worker_backend(tmp_path):
    sample = tmp_path / "sample.bin"
    idb = tmp_path / "sample.bin.i64"
    sample.write_bytes(b"x")
    idb.write_bytes(b"idb")
    restore = _patch_discovery(
        instances=[
            {
                "host": "127.0.0.1",
                "port": 31337,
                "pid": 999,
                "binary": "sample.bin",
                "idb_path": str(idb),
                "started_at": "now",
            }
        ],
        probe=True,
    )
    try:
        sup = _FakeSupervisor()
        session = sup.open_session(str(sample), session_id="sample", mode="prefer_headless")
        assert session.backend == "worker"
        assert session.owned is True
        assert sup.opened, "legacy GUI registration should not be adopted as a worker"
    finally:
        restore()


def test_idb_list_omits_unadopted_when_already_adopted(tmp_path, monkeypatch):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    idb = tmp_path / "sample.bin.i64"
    idb.write_bytes(b"idb")
    restore = _patch_discovery(
        instances=[
            {
                "host": "127.0.0.1",
                "port": 31337,
                "pid": 1234,
                "binary": "sample.bin",
                "idb_path": str(idb),
                "started_at": "now",
            }
        ],
        probe=True,
    )
    try:
        sup = _FakeSupervisor()
        sup.open_session(str(sample), session_id="gui", mode="prefer_gui")
        monkeypatch.setattr(supmod._discovery, "probe_instance", lambda *_args, **_kwargs: True)
        listed = sup.list_sessions()
        assert all(entry["adopted"] for entry in listed)
        assert len(listed) == 1
    finally:
        restore()


def test_open_session_forwards_warmup_flags_and_captures_result(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    sup = _FakeSupervisor()
    session = sup.open_session(
        str(sample),
        session_id="sample",
        run_auto_analysis=False,
        build_caches=True,
        init_hexrays=True,
    )
    args = sup.opened[0][1]
    assert args["build_caches"] is True
    assert args["init_hexrays"] is True
    assert args["run_auto_analysis"] is False
    assert session.last_warmup is not None
    assert session.last_warmup["ok"] is True


def test_open_session_forwards_idle_ttl_sec(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    sup = _FakeSupervisor()
    sup.open_session(str(sample), session_id="sample", idle_ttl_sec=1800)
    args = sup.opened[0][1]
    assert args["idle_ttl_sec"] == 1800


def test_open_session_defaults_idle_ttl_sec_to_baseline(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    sup = _FakeSupervisor()
    sup.open_session(str(sample), session_id="sample")
    args = sup.opened[0][1]
    assert args["idle_ttl_sec"] == 600


def test_open_session_skips_warmup_when_flags_disabled(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    sup = _FakeSupervisor()
    session = sup.open_session(
        str(sample),
        session_id="sample",
        build_caches=False,
        init_hexrays=False,
    )
    args = sup.opened[0][1]
    assert args["build_caches"] is False
    assert args["init_hexrays"] is False
    assert session.last_warmup is None


def test_resolve_session_requires_database():
    sup = _FakeSupervisor()
    for value in (None, ""):
        try:
            sup.resolve_session(value)
        except RuntimeError as e:
            assert "database is required" in str(e)
        else:
            raise AssertionError(f"expected RuntimeError for database={value!r}")


def test_tool_error_result_omits_structured_content():
    result = supmod._call_tool_result({"error": "no database"}, is_error=True)
    assert result["isError"] is True
    assert "structuredContent" not in result


def test_open_session_reuses_schema_worker(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    sup = _FakeSupervisor()
    sup.worker_tools()  # creates the idle/schema worker
    session = sup.open_session(str(sample), session_id="sample")
    assert session.session_id == "sample"
    assert sup.opened[0][1]["preferred_session_id"] == "sample"


def test_resolve_session_only_accepts_session_id(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    sup = _FakeSupervisor()
    sup.open_session(str(sample), session_id="sample")

    assert sup.resolve_session("sample").session_id == "sample"

    for selector in ("sample.bin", str(sample), str(sample.resolve())):
        try:
            sup.resolve_session(selector)
        except RuntimeError as e:
            assert "not found" in str(e)
        else:
            raise AssertionError(f"expected RuntimeError for selector={selector!r}")


def test_open_session_uses_matching_gui_instance(tmp_path):
    sample = tmp_path / "sample.bin"
    idb = tmp_path / "sample.bin.i64"
    sample.write_bytes(b"x")
    idb.write_bytes(b"idb")
    restore = _patch_discovery(
        instances=[
            {
                "host": "127.0.0.1",
                "port": 31337,
                "pid": 999,
                "binary": "sample.bin",
                "idb_path": str(idb),
                "started_at": "now",
            }
        ],
        probe=True,
    )
    try:
        sup = _FakeSupervisor()
        session = sup.open_session(str(sample), session_id="gui", mode="prefer_gui")
        assert session.backend == "gui"
        assert session.host == "127.0.0.1"
        assert session.port == 31337
        assert session.pid == 999
        assert sup.resolve_session("gui").session_id == "gui"
        assert sup.opened == []
    finally:
        restore()


def test_open_session_removes_stale_existing_mapping(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    restore = _patch_discovery(instances=[], probe=False)
    try:
        sup = _FakeSupervisor()
        stale = supmod.WorkerSession(
            session_id="stale",
            input_path=str(sample.resolve()),
            filename="sample.bin",
            process=_DeadProcess(),
        )
        with sup._lock:
            sup._register_session_locked(stale, str(sample.resolve()))
        session = sup.open_session(str(sample), session_id="new")
        assert session.session_id == "new"
        assert "stale" not in sup.sessions
    finally:
        restore()


def test_open_session_ignores_dead_workers_for_max_worker_limit(tmp_path):
    stale_path = tmp_path / "stale.bin"
    new_path = tmp_path / "new.bin"
    stale_path.write_bytes(b"stale")
    new_path.write_bytes(b"new")
    restore = _patch_discovery(instances=[], probe=False)
    try:
        sup = _FakeSupervisor()
        sup.max_workers = 1
        stale = supmod.WorkerSession(
            session_id="stale",
            input_path=str(stale_path.resolve()),
            filename="stale.bin",
            process=_DeadProcess(),
        )
        with sup._lock:
            sup._register_session_locked(stale, str(stale_path.resolve()))

        session = sup.open_session(str(new_path), session_id="new")

        assert session.session_id == "new"
        assert "stale" not in sup.sessions
    finally:
        restore()


def test_resolve_session_removes_unreachable_worker(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    sup = _FakeSupervisor()
    session = sup.open_session(str(sample), session_id="sample")
    unreachable = {session.session_id}

    def fake_reachable(candidate):
        if candidate.session_id in unreachable:
            return False
        return candidate.is_alive()

    sup._session_is_reachable = fake_reachable

    try:
        sup.resolve_session("sample")
    except RuntimeError as e:
        assert "not reachable" in str(e)
    else:
        raise AssertionError("expected RuntimeError")

    assert "sample" not in sup.sessions
    assert session.process.returncode == 0


def test_open_session_prunes_unreachable_existing_mapping(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    restore = _patch_discovery(instances=[], probe=False)
    try:
        sup = _FakeSupervisor()
        stale = supmod.WorkerSession(
            session_id="stale",
            input_path=str(sample.resolve()),
            filename="sample.bin",
            process=_FakeProcess(),
        )
        with sup._lock:
            sup._register_session_locked(stale, str(sample.resolve()))

        sup._session_is_reachable = lambda session: session.session_id != "stale" and session.is_alive()

        session = sup.open_session(str(sample), session_id="new")

        assert session.session_id == "new"
        assert "stale" not in sup.sessions
    finally:
        restore()


def test_probe_session_health_reports_tcp_connect_failure(monkeypatch):
    sup = supmod.IdalibSupervisor(supmod.McpServer("test"))
    worker = supmod.WorkerSession(
        session_id="worker",
        input_path="sample.bin",
        filename="sample.bin",
        host="127.0.0.1",
        port=12345,
        process=_FakeProcess(),
    )

    def fail_connect(*_args, **_kwargs):
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(supmod.socket, "create_connection", fail_connect)

    health = sup._probe_session_health(worker)

    assert health["reachable"] is False
    assert health["tcp_connect"] is False
    assert health["rpc_ping"] is None
    assert health["failed_probe"] == "tcp_connect"
    assert "refused" in health["error"]


def test_probe_session_health_reports_rpc_ping_failure(monkeypatch):
    sup = supmod.IdalibSupervisor(supmod.McpServer("test"))
    worker = supmod.WorkerSession(
        session_id="worker",
        input_path="sample.bin",
        filename="sample.bin",
        host="127.0.0.1",
        port=12345,
        process=_FakeProcess(),
    )

    class _FakeSocket:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    monkeypatch.setattr(supmod.socket, "create_connection", lambda *_args, **_kwargs: _FakeSocket())
    sup._worker_rpc = lambda *_args, **_kwargs: (_ for _ in ()).throw(TimeoutError("rpc timeout"))

    health = sup._probe_session_health(worker)

    assert health["reachable"] is False
    assert health["tcp_connect"] is True
    assert health["rpc_ping"] is False
    assert health["failed_probe"] == "rpc_ping"
    assert "rpc timeout" in health["error"]


def _silent_worker_supervisor(monkeypatch, *, process):
    """Supervisor whose worker accepts TCP but never answers ping."""
    sup = supmod.IdalibSupervisor(supmod.McpServer("test"))
    worker = supmod.WorkerSession(
        session_id="worker",
        input_path="sample.bin",
        filename="sample.bin",
        host="127.0.0.1",
        port=12345,
        process=process,
    )

    class _FakeSocket:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    monkeypatch.setattr(
        supmod.socket, "create_connection", lambda *_a, **_k: _FakeSocket()
    )
    sup._worker_rpc = lambda *_a, **_k: (_ for _ in ()).throw(TimeoutError("busy"))
    monkeypatch.setattr(supmod, "WORKER_HEALTH_RETRIES", 1)
    return sup, worker


def test_probe_reports_live_but_silent_worker_as_busy(monkeypatch):
    sup, worker = _silent_worker_supervisor(monkeypatch, process=_FakeProcess())

    health = sup._probe_session_health(worker)

    assert health["state"] == "busy"
    assert health["reachable"] is False


def test_probe_reports_exited_worker_as_dead(monkeypatch):
    sup, worker = _silent_worker_supervisor(monkeypatch, process=_DeadProcess())

    health = sup._probe_session_health(worker)

    assert health["state"] == "dead"
    assert health["failed_probe"] == "process"


def test_resolve_session_keeps_busy_worker(monkeypatch):
    process = _FakeProcess()
    sup, worker = _silent_worker_supervisor(monkeypatch, process=process)
    with sup._lock:
        sup._register_session_locked(worker, worker.input_path)

    resolved = sup.resolve_session("worker")

    assert resolved is worker
    assert "worker" in sup.sessions
    assert process.returncode is None
    assert worker.unresponsive_since is not None


def test_resolve_session_does_not_retry_probe_on_busy_worker(monkeypatch):
    """Busy calls are forwarded, so extra probing is pure added latency."""
    sup, worker = _silent_worker_supervisor(monkeypatch, process=_FakeProcess())
    with sup._lock:
        sup._register_session_locked(worker, worker.input_path)
    monkeypatch.setattr(supmod, "WORKER_HEALTH_RETRIES", 5)
    probes = []
    original = sup._probe_session_health
    sup._probe_session_health = lambda *a, **kw: (
        probes.append(kw), original(*a, **kw)
    )[1]

    sup.resolve_session("worker")

    assert len(probes) == 1
    assert probes[0]["rpc_timeout"] == supmod.WORKER_QUICK_RPC_TIMEOUT_SEC


def test_resolve_session_reaps_worker_wedged_past_grace(monkeypatch):
    process = _FakeProcess()
    sup, worker = _silent_worker_supervisor(monkeypatch, process=process)
    with sup._lock:
        sup._register_session_locked(worker, worker.input_path)
    monkeypatch.setattr(supmod, "WORKER_WEDGED_GRACE_SEC", 60.0)
    worker.unresponsive_since = supmod.time.monotonic() - 120.0

    try:
        sup.resolve_session("worker")
    except RuntimeError as e:
        assert "not reachable" in str(e)
    else:
        raise AssertionError("expected RuntimeError")

    assert "worker" not in sup.sessions
    assert process.returncode == 0


def test_zero_wedged_grace_never_reaps_live_worker(monkeypatch):
    process = _FakeProcess()
    sup, worker = _silent_worker_supervisor(monkeypatch, process=process)
    with sup._lock:
        sup._register_session_locked(worker, worker.input_path)
    monkeypatch.setattr(supmod, "WORKER_WEDGED_GRACE_SEC", 0.0)
    worker.unresponsive_since = supmod.time.monotonic() - 10_000.0

    assert sup.resolve_session("worker") is worker
    assert process.returncode is None


def test_list_sessions_marks_busy_worker_active(monkeypatch):
    sup, worker = _silent_worker_supervisor(monkeypatch, process=_FakeProcess())
    with sup._lock:
        sup._register_session_locked(worker, worker.input_path)
    monkeypatch.setattr(supmod._discovery, "discover_instances", lambda: [])

    entry = sup.list_sessions()[0]

    assert entry["is_active"] is True
    assert entry["busy"] is True


def test_handle_tools_call_reports_busy_on_worker_timeout(monkeypatch, tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    sup = _FakeSupervisor()
    sup.open_session(str(sample), session_id="sample")

    def timeout_rpc(*_a, **_k):
        raise supmod.socket.timeout("timed out")

    sup._worker_rpc = timeout_rpc
    old_supervisor = supmod.supervisor
    supmod.supervisor = sup
    try:
        result = supmod._handle_tools_call(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "decompile",
                    "arguments": {"addr": "0x1000", "database": "sample"},
                },
            }
        )
    finally:
        supmod.supervisor = old_supervisor

    assert result is not None
    assert result["result"]["isError"] is True
    assert "still busy" in result["result"]["content"][0]["text"]
    assert "sample" in sup.sessions


def test_list_sessions_reports_is_active_from_health_probe(tmp_path):
    first = tmp_path / "first.bin"
    second = tmp_path / "second.bin"
    first.write_bytes(b"1")
    second.write_bytes(b"2")
    sup = _FakeSupervisor()
    sup.open_session(str(first), session_id="first")
    sup.open_session(str(second), session_id="second")

    sup._session_is_reachable = lambda session: session.session_id == "first"
    supmod._discovery.discover_instances = lambda: []

    listed = {s["session_id"]: s["is_active"] for s in sup.list_sessions()}
    assert listed == {"first": True, "second": False}


def test_close_session_saves_and_terminates_owned_worker(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    sup = _FakeSupervisor()
    session = sup.open_session(str(sample), session_id="sample")

    result = sup.close_session("sample", save=True)

    assert result["success"] is True
    assert result["saved"] is True
    assert result["owned"] is True
    assert ("idb_save", None) in sup.tool_calls
    assert "sample" not in sup.sessions
    assert sup.path_to_session == {}
    assert session.process.returncode == 0


def test_close_session_without_save_skips_idb_save(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    sup = _FakeSupervisor()
    session = sup.open_session(str(sample), session_id="sample")

    result = sup.close_session("sample", save=False)

    assert result["saved"] is None
    assert all(name != "idb_save" for name, _ in sup.tool_calls)
    assert "sample" not in sup.sessions
    assert session.process.returncode == 0


def test_close_session_unknown_session_raises():
    sup = _FakeSupervisor()
    try:
        sup.close_session("nope")
    except RuntimeError as e:
        assert "not found" in str(e)
    else:
        raise AssertionError("expected RuntimeError for unknown session")


def test_close_session_requires_database():
    sup = _FakeSupervisor()
    try:
        sup.close_session("")
    except RuntimeError as e:
        assert "database is required" in str(e)
    else:
        raise AssertionError("expected RuntimeError for empty database")


def test_close_session_detaches_adopted_worker_without_killing(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    sup = _FakeSupervisor()
    adopted = supmod.WorkerSession(
        session_id="adopted",
        input_path=str(sample.resolve()),
        filename="sample.bin",
        process=_FakeProcess(),
        owned=False,
    )
    with sup._lock:
        sup._register_session_locked(adopted, str(sample.resolve()))

    result = sup.close_session("adopted", save=False)

    assert result["owned"] is False
    assert "adopted" not in sup.sessions
    assert sup.path_to_session == {}
    assert adopted.process.returncode is None


def test_close_session_reports_save_failure_but_still_closes(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")

    class _SaveFailsSupervisor(_FakeSupervisor):
        def call_worker_tool(self, worker, name, arguments=None, *, timeout=None):
            if name == "idb_save":
                self.tool_calls.append((name, arguments))
                return {"ok": False, "path": None, "error": "disk full"}
            return super().call_worker_tool(worker, name, arguments)

    sup = _SaveFailsSupervisor()
    session = sup.open_session(str(sample), session_id="sample")

    result = sup.close_session("sample", save=True)

    assert result["saved"] is False
    assert result["save_error"] == "disk full"
    assert "sample" not in sup.sessions
    assert session.process.returncode == 0


def test_close_session_frees_worker_slot(tmp_path):
    first = tmp_path / "first.bin"
    second = tmp_path / "second.bin"
    first.write_bytes(b"1")
    second.write_bytes(b"2")
    restore = _patch_discovery(instances=[], probe=False)
    try:
        sup = _FakeSupervisor()
        sup.max_workers = 1
        sup.open_session(str(first), session_id="first")

        # A second open is blocked while the single slot is occupied.
        try:
            sup.open_session(str(second), session_id="second")
        except RuntimeError as e:
            assert "Maximum idalib worker count reached" in str(e)
        else:
            raise AssertionError("expected the worker limit to be reached")

        sup.close_session("first", save=False)

        reopened = sup.open_session(str(second), session_id="second")
        assert reopened.session_id == "second"
    finally:
        restore()


def test_close_session_skips_save_when_unreachable(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    sup = _FakeSupervisor()
    session = sup.open_session(str(sample), session_id="sample")
    sup._session_is_reachable = lambda candidate: False

    result = sup.close_session("sample", save=True)

    assert result["saved"] is None
    assert all(name != "idb_save" for name, _ in sup.tool_calls)
    assert "sample" not in sup.sessions
    assert session.process.returncode == 0


def test_idb_close_tool_returns_error_for_unknown_session():
    old_supervisor = supmod.supervisor
    supmod.supervisor = _FakeSupervisor()
    try:
        result = supmod.idb_close("nope")
        assert "not found" in result["error"]
    finally:
        supmod.supervisor = old_supervisor


def test_idb_close_is_a_management_tool_symbol():
    assert "idb_close" in supmod.IDB_MANAGEMENT_TOOLS
    assert callable(supmod.idb_close)


def test_supervisor_uses_idb_prefixed_management_tools_only():
    """No legacy names should leak into IDB_MANAGEMENT_TOOLS or module symbols."""
    legacy = {
        "open_database",
        "idalib_close",
        "idalib_list",
        "idalib_save",
        "idalib_switch",
        "idalib_unbind",
        "idalib_current",
        "idalib_warmup",
        "idalib_health",
    }
    assert supmod.IDB_MANAGEMENT_TOOLS == {"idb_open", "idb_list", "idb_close"}
    for name in legacy:
        assert not hasattr(supmod, name), f"{name} should have been deleted"
    for typename in ("IdalibWarmupResult", "IdalibHealthResult"):
        assert not hasattr(supmod, typename), f"{typename} should have been deleted"
    # --stdio-shared and its support code should be gone.
    for name in (
        "_stdio_proxy",
        "_open_stdio_initial_database",
        "_ensure_shared_http_supervisor",
        "_spawn_shared_http_supervisor",
        "_probe_http_supervisor",
        "_http_jsonrpc",
        "_stdio_shared_session_id",
    ):
        assert not hasattr(supmod, name), f"{name} should have been deleted"


def test_open_session_race_discards_losing_worker_for_existing_path(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")

    class _RaceSupervisor(_FakeSupervisor):
        def call_worker_tool(self, worker, name, arguments=None, *, timeout=None):
            result = super().call_worker_tool(worker, name, arguments)
            if name == "idb_open":
                existing = supmod.WorkerSession(
                    session_id="winner",
                    input_path=str(sample.resolve()),
                    filename="sample.bin",
                    process=_FakeProcess(),
                )
                with self._lock:
                    self._register_session_locked(existing, str(sample.resolve()))
            return result

    restore = _patch_discovery(instances=[], probe=False)
    try:
        sup = _RaceSupervisor()
        session = sup.open_session(str(sample))
        assert session.session_id == "winner"
        assert set(sup.sessions) == {"winner"}
        assert sup.opened[0][1]["preferred_session_id"] != "winner"
    finally:
        restore()


def test_open_session_race_returns_existing_when_preferred_id_differs(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")

    class _RaceSupervisor(_FakeSupervisor):
        def call_worker_tool(self, worker, name, arguments=None, *, timeout=None):
            result = super().call_worker_tool(worker, name, arguments)
            if name == "idb_open":
                existing = supmod.WorkerSession(
                    session_id="winner",
                    input_path=str(sample.resolve()),
                    filename="sample.bin",
                    process=_FakeProcess(),
                )
                with self._lock:
                    self._register_session_locked(existing, str(sample.resolve()))
            return result

    restore = _patch_discovery(instances=[], probe=False)
    try:
        sup = _RaceSupervisor()
        session = sup.open_session(str(sample), session_id="loser")
        assert session.session_id == "winner"
        assert set(sup.sessions) == {"winner"}
    finally:
        restore()


def test_open_session_returns_existing_session_when_path_already_open(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    sup = _FakeSupervisor()
    first = sup.open_session(str(sample), session_id="alpha")
    again = sup.open_session(str(sample), session_id="beta")
    assert again is first
    assert again.session_id == "alpha"
    assert set(sup.sessions) == {"alpha"}


def test_open_session_race_rejects_duplicate_session_id_for_different_path(tmp_path):
    first = tmp_path / "first.bin"
    second = tmp_path / "second.bin"
    first.write_bytes(b"1")
    second.write_bytes(b"2")

    class _RaceSupervisor(_FakeSupervisor):
        def __init__(self):
            super().__init__()
            self.spawned = []

        def _spawn_worker(self):
            worker = super()._spawn_worker()
            self.spawned.append(worker)
            return worker

        def call_worker_tool(self, worker, name, arguments=None, *, timeout=None):
            result = super().call_worker_tool(worker, name, arguments)
            if name == "idb_open":
                existing = supmod.WorkerSession(
                    session_id=arguments["preferred_session_id"],
                    input_path=str(first.resolve()),
                    filename="first.bin",
                    process=_FakeProcess(),
                )
                with self._lock:
                    self._register_session_locked(existing, str(first.resolve()))
            return result

    restore = _patch_discovery(instances=[], probe=False)
    try:
        sup = _RaceSupervisor()
        try:
            sup.open_session(str(second), session_id="shared")
        except ValueError as e:
            assert "Session already exists: shared" in str(e)
        else:
            raise AssertionError("expected ValueError")

        assert set(sup.sessions) == {"shared"}
        assert sup.sessions["shared"].input_path == str(first.resolve())
        assert sup.path_to_session.get(sup._path_key(str(second.resolve()))) is None
        assert sup.spawned[0].process.returncode == 0
    finally:
        restore()


def test_closed_gui_session_reopens_headless(tmp_path):
    sample = tmp_path / "sample.bin"
    idb = tmp_path / "sample.bin.i64"
    sample.write_bytes(b"x")
    idb.write_bytes(b"idb")
    restore = _patch_discovery(
        instances=[
            {
                "host": "127.0.0.1",
                "port": 31337,
                "pid": 999,
                "binary": "sample.bin",
                "idb_path": str(idb),
                "started_at": "now",
            }
        ],
        probe=True,
    )
    try:
        sup = _FakeSupervisor()
        session = sup.open_session(str(sample), session_id="gui", mode="prefer_gui")
        assert session.backend == "gui"
        supmod._discovery.probe_instance = lambda *_args, **_kwargs: False
        reopened = sup.resolve_session("gui")
        assert reopened.backend == "worker"
        assert reopened.session_id == "gui"
        assert sup.opened[-1][1]["input_path"] == str(idb.resolve())
    finally:
        restore()


def test_closed_gui_session_falls_back_to_requested_binary_if_idb_is_stale(tmp_path):
    sample = tmp_path / "sample.bin"
    idb = tmp_path / "sample.bin.i64"
    sample.write_bytes(b"x")
    idb.write_bytes(b"idb")
    restore = _patch_discovery(
        instances=[
            {
                "host": "127.0.0.1",
                "port": 31337,
                "pid": 999,
                "binary": "sample.bin",
                "idb_path": str(idb),
                "started_at": "now",
            }
        ],
        probe=True,
    )
    try:
        sup = _FakeSupervisor()
        session = sup.open_session(str(sample), session_id="gui", mode="prefer_gui")
        assert session.backend == "gui"
        idb.unlink()
        supmod._discovery.probe_instance = lambda *_args, **_kwargs: False
        reopened = sup.resolve_session("gui")
        assert reopened.backend == "worker"
        assert reopened.session_id == "gui"
        assert sup.opened[-1][1]["input_path"] == str(sample.resolve())
    finally:
        restore()


def test_closed_gui_session_does_not_reappear_if_closed_during_headless_fallback(tmp_path):
    sample = tmp_path / "sample.bin"
    idb = tmp_path / "sample.bin.i64"
    sample.write_bytes(b"x")
    idb.write_bytes(b"idb")

    class _RaceSupervisor(_FakeSupervisor):
        def __init__(self):
            super().__init__()
            self.spawned = []

        def _spawn_worker(self):
            worker = super()._spawn_worker()
            self.spawned.append(worker)
            return worker

        def call_worker_tool(self, worker, name, arguments=None, *, timeout=None):
            result = super().call_worker_tool(worker, name, arguments)
            if name == "idb_open":
                # Simulate: the session disappears while the reopen worker
                # is doing the open. Drop it from the supervisor's registry
                # and tear down the spawning worker.
                sid = arguments["preferred_session_id"]
                with self._lock:
                    stale = self._unregister_session_locked(sid)
                if stale is not None:
                    self._terminate_worker(stale)
            return result

    restore = _patch_discovery(
        instances=[
            {
                "host": "127.0.0.1",
                "port": 31337,
                "pid": 999,
                "binary": "sample.bin",
                "idb_path": str(idb),
                "started_at": "now",
            }
        ],
        probe=True,
    )
    try:
        sup = _RaceSupervisor()
        session = sup.open_session(str(sample), session_id="gui", mode="prefer_gui")
        assert session.backend == "gui"
        supmod._discovery.probe_instance = lambda *_args, **_kwargs: False

        try:
            sup.resolve_session("gui")
        except RuntimeError as e:
            assert "was closed or replaced" in str(e)
        else:
            raise AssertionError("expected RuntimeError")

        assert "gui" not in sup.sessions
        assert sup.spawned[-1].process.returncode == 0
    finally:
        restore()


def test_probe_reports_busy_adopted_worker_as_busy(monkeypatch):
    """No Popen handle, but a completed TCP handshake proves it is alive."""
    sup, worker = _silent_worker_supervisor(monkeypatch, process=None)
    worker.owned = False

    health = sup._probe_session_health(worker)

    assert health["tcp_connect"] is True
    assert health["state"] == "busy"


def test_probe_reports_adopted_worker_with_no_listener_as_dead(monkeypatch):
    sup, worker = _silent_worker_supervisor(monkeypatch, process=None)
    worker.owned = False
    monkeypatch.setattr(
        supmod.socket,
        "create_connection",
        lambda *_a, **_k: (_ for _ in ()).throw(ConnectionRefusedError("refused")),
    )

    health = sup._probe_session_health(worker)

    assert health["tcp_connect"] is False
    assert health["state"] == "dead"


def test_resolve_session_keeps_busy_adopted_worker(monkeypatch):
    sup, worker = _silent_worker_supervisor(monkeypatch, process=None)
    worker.owned = False
    with sup._lock:
        sup._register_session_locked(worker, worker.input_path)

    assert sup.resolve_session("worker") is worker
    assert "worker" in sup.sessions


def test_open_session_returns_winner_when_concurrent_open_fails(tmp_path):
    """The loser of a same-path race must get the winner, not a locked-DB error."""
    binary = tmp_path / "sample.bin"
    binary.write_bytes(b"\x00")
    resolved = str(binary.resolve())

    winner = supmod.WorkerSession(
        session_id="winner",
        input_path=resolved,
        filename=binary.name,
        host="127.0.0.1",
        port=12345,
        process=_FakeProcess(),
    )

    class _LosingSupervisor(_FakeSupervisor):
        def call_worker_tool(self, worker, name, arguments=None, *, timeout=None):
            if name == "idb_open":
                # The winner registers while this open is in flight.
                with self._lock:
                    self._register_session_locked(winner, resolved)
                raise RuntimeError(f"Failed to open database: {resolved}")
            return super().call_worker_tool(worker, name, arguments, timeout=timeout)

    sup = _LosingSupervisor()
    cleaned: list = []
    sup._cleanup_partial_database = lambda *a, **k: cleaned.append(a)

    assert sup.open_session(resolved) is winner
    assert cleaned == [], "must not delete working files owned by the winner"


def test_open_session_still_raises_when_no_concurrent_winner(tmp_path):
    binary = tmp_path / "sample.bin"
    binary.write_bytes(b"\x00")

    class _FailingOpen(_FakeSupervisor):
        def call_worker_tool(self, worker, name, arguments=None, *, timeout=None):
            if name == "idb_open":
                raise RuntimeError("Failed to open database")
            return super().call_worker_tool(worker, name, arguments, timeout=timeout)

    sup = _FailingOpen()
    with pytest.raises(RuntimeError, match="Failed to open database"):
        sup.open_session(str(binary.resolve()))


def test_list_sessions_probes_in_parallel_without_holding_lock(tmp_path, monkeypatch):
    all_probing = Barrier(4)
    release = Event()
    monkeypatch.setattr(supmod._discovery, "discover_instances", lambda: [])
    states = {"s0": "ok", "s1": "busy", "s2": "dead"}

    class _ProbingSupervisor(_FakeSupervisor):
        def _probe_session_health(self, session, **_kwargs):
            all_probing.wait(timeout=5)
            assert release.wait(timeout=5)
            return {"state": states[session.session_id]}

    sup = _ProbingSupervisor()
    for session_id in states:
        path = tmp_path / f"{session_id}.i64"
        session = supmod.WorkerSession(session_id, str(path), path.name)
        sup._register_session_locked(session, str(path))

    with ThreadPoolExecutor(max_workers=2) as executor:
        listing = executor.submit(sup.list_sessions)
        try:
            all_probing.wait(timeout=5)
            peek = executor.submit(sup.peek_session, "s0")
            assert peek.result(timeout=3).session_id == "s0"
        finally:
            release.set()
        entries = listing.result(timeout=5)

    assert [(entry["session_id"], entry["is_active"], entry["busy"]) for entry in entries] == [
        ("s0", True, False),
        ("s1", True, True),
        ("s2", False, False),
    ]


def test_discover_instances_probes_in_parallel_and_keeps_updated_registration(tmp_path, monkeypatch):
    discovery = supmod._import_discovery()
    monkeypatch.setattr(discovery, "get_instances_dir", lambda: str(tmp_path))
    entries = [
        (9101, "2026-01-01T00:00:03+00:00"),
        (9102, "2026-01-01T00:00:01+00:00"),
        (9103, "2026-01-01T00:00:02+00:00"),
        (9104, "2026-01-01T00:00:02+00:00"),
        (9105, "2026-01-01T00:00:02+00:00"),
    ]
    registrations = {}
    for port, started_at in entries:
        path = tmp_path / f"instance_{port}.json"
        path.write_text(
            json.dumps({"host": "127.0.0.1", "port": port, "pid": os.getpid(), "started_at": started_at}),
            encoding="utf-8",
        )
        registrations[port] = path

    all_probing = Barrier(len(entries))

    def probe(_host, port, *, timeout):
        all_probing.wait(timeout=5)
        assert timeout == 1.0
        if port == 9105:
            original = registrations[port]
            fresh = json.loads(original.read_text(encoding="utf-8"))
            fresh["binary"] = "new"
            replacement = tmp_path / "new-registration.tmp"
            replacement.write_text(json.dumps(fresh), encoding="utf-8")
            replacement.replace(original)
        return port not in {9103, 9105}

    monkeypatch.setattr(discovery, "probe_instance", probe)
    found = discovery.discover_instances()

    assert [instance["port"] for instance in found] == [9102, 9104, 9101]
    assert not registrations[9103].exists()
    assert json.loads(registrations[9105].read_text(encoding="utf-8"))["binary"] == "new"


def test_handle_tools_call_forwards_directly_without_preflight_probe(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    sup = _FakeSupervisor()
    session = sup.open_session(str(sample), session_id="sample")
    session.unresponsive_since = supmod.time.monotonic() - 10.0

    resolve_calls = 0
    probe_calls = 0
    rpc_calls = []

    def fail_resolve(*_args, **_kwargs):
        nonlocal resolve_calls
        resolve_calls += 1
        raise AssertionError("resolve_session should not be called on healthy direct forward")

    def fail_probe(*_args, **_kwargs):
        nonlocal probe_calls
        probe_calls += 1
        raise AssertionError("_probe_session_health should not be called on healthy direct forward")

    def fake_rpc(target, payload, timeout=None):
        rpc_calls.append((target, payload, timeout))
        return {"jsonrpc": "2.0", "id": payload.get("id"), "result": {"content": [], "isError": False}}

    sup.resolve_session = fail_resolve
    sup._probe_session_health = fail_probe
    sup._worker_rpc = fake_rpc

    old_supervisor = supmod.supervisor
    supmod.supervisor = sup
    try:
        req = {
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": {"name": "decompile", "arguments": {"addr": "0x1000", "database": "sample"}},
        }
        result = supmod._handle_tools_call(req)
    finally:
        supmod.supervisor = old_supervisor

    assert result["id"] == 42
    assert resolve_calls == 0
    assert probe_calls == 0
    assert len(rpc_calls) == 1
    assert rpc_calls[0][0] is session
    assert rpc_calls[0][1]["params"]["arguments"] == {"addr": "0x1000"}
    # Caller request and arguments dicts must remain unmodified
    assert req["params"]["arguments"] == {"addr": "0x1000", "database": "sample"}
    assert session.unresponsive_since is None
    assert session.last_healthy_at is not None


def test_handle_tools_call_detects_exited_owned_worker_locally(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    sup = _FakeSupervisor()
    session = sup.open_session(str(sample), session_id="sample")
    session.process = _DeadProcess()
    session.last_healthy_at = supmod.time.monotonic()

    rpc_calls = 0

    def fail_rpc(*_args, **_kwargs):
        nonlocal rpc_calls
        rpc_calls += 1
        raise AssertionError("_worker_rpc should not be called when owned worker already exited")

    sup._worker_rpc = fail_rpc
    old_supervisor = supmod.supervisor
    supmod.supervisor = sup
    try:
        result = supmod._handle_tools_call(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "decompile", "arguments": {"addr": "0x1000", "database": "sample"}},
            }
        )
    finally:
        supmod.supervisor = old_supervisor

    assert rpc_calls == 0
    assert result["result"]["isError"] is True
    assert "Worker for session 'sample' is not reachable" in result["result"]["content"][0]["text"]
    assert "sample" not in sup.sessions


@pytest.mark.parametrize("known_unsent", [True, False])
def test_handle_tools_call_reopens_gui_and_retries_only_when_known_unsent(monkeypatch, tmp_path, known_unsent):
    sample = tmp_path / "sample.bin"
    idb = tmp_path / "sample.bin.i64"
    sample.write_bytes(b"x")
    idb.write_bytes(b"idb")
    monkeypatch.setattr(supmod._discovery, "discover_instances", lambda: [{
        "host": "127.0.0.1",
        "port": 31337,
        "pid": 999,
        "binary": sample.name,
        "idb_path": str(idb),
        "started_at": "now",
    }])
    monkeypatch.setattr(supmod._discovery, "probe_instance", lambda *_a, **_k: True)
    sup = _FakeSupervisor()
    gui = sup.open_session(str(sample), session_id="gui", mode="prefer_gui")
    assert gui.backend == "gui"
    gui.last_healthy_at = supmod.time.monotonic()
    monkeypatch.setattr(supmod._discovery, "probe_instance", lambda *_a, **_k: False)

    rpc_targets = []
    original_rpc = sup._worker_rpc

    def flaky_rpc(target, payload, *, timeout=None):
        rpc_targets.append(target)
        if target is gui:
            if known_unsent:
                raise supmod._WorkerConnectError("GUI unavailable before send")
            raise supmod.http.client.RemoteDisconnected("GUI disconnected awaiting response")
        return original_rpc(target, payload, timeout=timeout)

    monkeypatch.setattr(sup, "_worker_rpc", flaky_rpc)
    monkeypatch.setattr(supmod, "supervisor", sup)
    result = supmod._handle_tools_call({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/call",
        "params": {"name": "sample_tool", "arguments": {"database": "gui"}},
    })

    replacement = sup.sessions["gui"]
    assert replacement is not gui
    assert replacement.backend == "worker"
    assert sup.opened[-1][1]["input_path"] == str(idb.resolve())
    assert rpc_targets == ([gui, replacement] if known_unsent else [gui])
    if known_unsent:
        assert result["result"] == {"ok": True}
        assert replacement.last_healthy_at is not None
    else:
        assert result["result"]["isError"] is True

def test_handle_tools_call_does_not_retry_when_resolve_returns_same_session(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    sup = _FakeSupervisor()
    session = sup.open_session(str(sample), session_id="sample")
    rpc_calls = 0

    def fail_rpc(*_args, **_kwargs):
        nonlocal rpc_calls
        rpc_calls += 1
        raise supmod.http.client.RemoteDisconnected("remote closed")

    sup._worker_rpc = fail_rpc
    sup.resolve_session = lambda _db: session

    old_supervisor = supmod.supervisor
    supmod.supervisor = sup
    try:
        result = supmod._handle_tools_call(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "decompile", "arguments": {"addr": "0x1000", "database": "sample"}},
            }
        )
    finally:
        supmod.supervisor = old_supervisor

    assert rpc_calls == 1
    assert result["result"]["isError"] is True
    assert "remote closed" in result["result"]["content"][0]["text"]


def test_handle_tools_call_timeout_tracks_busy_and_reaps_wedged(monkeypatch, tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    sup = _FakeSupervisor()
    session = sup.open_session(str(sample), session_id="sample")
    sup._worker_rpc = lambda *_a, **_k: (_ for _ in ()).throw(supmod.socket.timeout("timed out"))

    monkeypatch.setattr(supmod, "WORKER_WEDGED_GRACE_SEC", 60.0)
    old_supervisor = supmod.supervisor
    supmod.supervisor = sup
    try:
        # Within grace window: marks unresponsive_since and keeps session open
        res1 = supmod._handle_tools_call(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {"name": "decompile", "arguments": {"addr": "0x1000", "database": "sample"}},
            }
        )
        assert res1["result"]["isError"] is True
        assert "still busy" in res1["result"]["content"][0]["text"]
        assert session.unresponsive_since is not None
        assert "sample" in sup.sessions

        # Past grace window: delegates to resolve_session which confirms & reaps
        session.unresponsive_since = supmod.time.monotonic() - 120.0
        sup._probe_session_health = lambda *_a, **_k: {"state": "dead", "reachable": False}
        res2 = supmod._handle_tools_call(
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {"name": "decompile", "arguments": {"addr": "0x1000", "database": "sample"}},
            }
        )
        assert res2["result"]["isError"] is True
        assert "not reachable" in res2["result"]["content"][0]["text"]
        assert "sample" not in sup.sessions
    finally:
        supmod.supervisor = old_supervisor


def test_supervisor_uses_shallow_copies_without_deepcopy(monkeypatch, tmp_path):
    import copy

    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    sup = _FakeSupervisor()
    sup.open_session(str(sample), session_id="sample")

    deepcopy_calls = 0

    def fail_deepcopy(*_args, **_kwargs):
        nonlocal deepcopy_calls
        deepcopy_calls += 1
        raise AssertionError("copy.deepcopy should not be called")

    monkeypatch.setattr(copy, "deepcopy", fail_deepcopy)

    tools1 = sup.worker_tools()
    tools2 = sup.worker_tools()
    assert tools1 == tools2
    assert tools1 is not tools2

    res1 = sup.worker_resources("resources/list")
    res2 = sup.worker_resources("resources/list")
    assert res1 == res2
    assert res1 is not res2

    req = {
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {
            "name": "decompile",
            "arguments": {"database": "sample", "nested": {"items": [1, 2, 3]}},
        },
    }
    old_supervisor = supmod.supervisor
    supmod.supervisor = sup
    try:
        out = supmod._handle_tools_call(req)
    finally:
        supmod.supervisor = old_supervisor

    assert out is not None
    assert deepcopy_calls == 0
    assert req["params"]["arguments"]["database"] == "sample"
    assert req["params"]["arguments"]["nested"] == {"items": [1, 2, 3]}



def test_worker_rpc_never_resends_tool_after_pooled_response_is_lost(monkeypatch):
    calls = []

    class LostResponse:
        def request(self, method, path, body, headers):
            calls.append(json.loads(body))

        def getresponse(self):
            raise supmod.http.client.RemoteDisconnected("no response")

        def close(self):
            pass

    supervisor = _FakeSupervisor()
    worker = supervisor._spawn_worker()
    monkeypatch.setattr(supervisor, "_acquire_worker_conn", lambda *_: (LostResponse(), True))
    monkeypatch.setattr(
        supmod.http.client, "HTTPConnection", lambda *_args, **_kwargs: pytest.fail("unexpected retry")
    )
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call"}
    with pytest.raises(supmod.http.client.RemoteDisconnected):
        supmod.IdalibSupervisor._worker_rpc(supervisor, worker, call)
    assert calls == [call]


def test_cached_worker_metadata_has_detached_nested_results(monkeypatch):
    supervisor = _FakeSupervisor()
    original_rpc = supervisor._worker_rpc
    methods = []

    def query(worker, payload, *, timeout=None):
        method = payload["method"]
        methods.append(method)
        if method == "resources/list":
            return {"result": {"resources": [{"uri": "test://resource", "annotations": {"priority": 0.5}}]}}
        return original_rpc(worker, payload, timeout=timeout)

    monkeypatch.setattr(supervisor, "_worker_rpc", query)
    tools = supervisor.worker_tools()
    tools[0]["inputSchema"]["properties"]["addr"]["type"] = "number"
    tools[0]["inputSchema"]["properties"]["database"]["description"] = "changed"
    resources = supervisor.worker_resources("resources/list")
    resources[0]["annotations"]["priority"] = 0.0
    assert supervisor.worker_tools()[0]["inputSchema"]["properties"]["addr"]["type"] == "string"
    assert supervisor.worker_tools()[0]["inputSchema"]["properties"]["database"] == supmod._DATABASE_ARG_SCHEMA
    assert supervisor.worker_resources("resources/list")[0]["annotations"]["priority"] == 0.5
    assert methods.count("tools/list") == methods.count("resources/list") == 1


def test_worker_rpc_connection_failure_happens_before_request_write(monkeypatch):
    class FailedConnect:
        def connect(self):
            raise ConnectionRefusedError("connection refused")

        def request(self, *_args):
            pytest.fail("request written without a connection")

        def close(self):
            pass

    supervisor = _FakeSupervisor()
    worker = supervisor._spawn_worker()
    monkeypatch.setattr(supervisor, "_acquire_worker_conn", lambda *_: (FailedConnect(), False))
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call"}
    with pytest.raises(supmod._WorkerConnectError, match="connection refused"):
        supmod.IdalibSupervisor._worker_rpc(supervisor, worker, call)


def test_handle_tools_call_loopback_direct_forwarding_avoids_probes(monkeypatch, tmp_path):
    """Forwarded calls share one loopback connection and send exactly one RPC each."""
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    received_requests: list[dict] = []
    tcp_accepts = 0

    class _CountingServer(ThreadingHTTPServer):
        def get_request(self):
            nonlocal tcp_accepts
            tcp_accepts += 1
            return super().get_request()

    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True

        def log_message(self, format, *args):  # noqa: A002
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            received_requests.append(body)
            resp = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": body.get("id"),
                    "result": {
                        "content": [{"type": "text", "text": '{"ok":true}'}],
                        "isError": False,
                    },
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    server = _CountingServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()

    sup = supmod.IdalibSupervisor(supmod.McpServer("test"))
    session = supmod.WorkerSession(
        session_id="sample",
        input_path=str(sample.resolve()),
        filename="sample.bin",
        host="127.0.0.1",
        port=port,
        process=_FakeProcess(),
    )
    with sup._lock:
        sup._register_session_locked(session, str(sample.resolve()))

    probe_calls = 0

    def fail_probe(*_args, **_kwargs):
        nonlocal probe_calls
        probe_calls += 1
        raise AssertionError("pre-flight health probe should not run on healthy forward")

    monkeypatch.setattr(sup, "_probe_session_health", fail_probe)
    monkeypatch.setattr(supmod, "supervisor", sup)
    try:
        for request_id in range(1, 4):
            res = supmod._handle_tools_call(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "method": "tools/call",
                    "params": {
                        "name": "sample_tool",
                        "arguments": {"value": request_id, "database": "sample"},
                    },
                }
            )
            assert res is not None
            assert res["id"] == request_id
            assert res["result"]["isError"] is False
    finally:
        sup.shutdown()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    assert probe_calls == 0
    assert tcp_accepts == 1
    assert [request["method"] for request in received_requests] == ["tools/call"] * 3
    assert [request["params"]["arguments"] for request in received_requests] == [
        {"value": 1}, {"value": 2}, {"value": 3},
    ]


def test_handle_tools_call_transport_error_evicts_dead_adopted_worker(monkeypatch, tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    sup = supmod.IdalibSupervisor(supmod.McpServer("test"))
    adopted = supmod.WorkerSession(
        session_id="adopted",
        input_path=str(sample.resolve()),
        filename="sample.bin",
        host="127.0.0.1",
        port=12345,
        process=None,
        backend="worker",
        owned=False,
        last_healthy_at=supmod.time.monotonic(),
    )
    with sup._lock:
        sup._register_session_locked(adopted, str(sample.resolve()))

    def refuse_connection(*_args, **_kwargs):
        raise ConnectionRefusedError("connection refused")

    monkeypatch.setattr(supmod.socket, "create_connection", refuse_connection)
    monkeypatch.setattr(supmod, "supervisor", sup)
    res = supmod._handle_tools_call({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "sample_tool", "arguments": {"database": "adopted"}},
    })

    assert res is not None
    assert res["result"]["isError"] is True
    assert "Worker for session 'adopted' is not reachable" in res["result"]["content"][0]["text"]
    assert "adopted" not in sup.sessions


def test_lock_released_during_spawn_worker_and_discovery(tmp_path):
    sample_a = tmp_path / "a.bin"
    sample_b = tmp_path / "b.bin"
    sample_a.write_bytes(b"a")
    sample_b.write_bytes(b"b")

    entered_spawn = Event()
    release_spawn = Event()

    class _BlockingSpawnSupervisor(_FakeSupervisor):
        def _spawn_worker(self):
            entered_spawn.set()
            assert release_spawn.wait(timeout=5)
            return super()._spawn_worker()

    restore = _patch_discovery(instances=[], probe=False)
    try:
        sup = _BlockingSpawnSupervisor()
        existing = supmod.WorkerSession(
            session_id="existing",
            input_path=str(sample_a.resolve()),
            filename="a.bin",
            process=_FakeProcess(),
        )
        with sup._lock:
            sup._register_session_locked(existing, str(sample_a.resolve()))

        result_holder: list[supmod.WorkerSession] = []
        t = Thread(
            target=lambda: result_holder.append(
                sup.open_session(str(sample_b), session_id="b")
            )
        )
        t.start()
        assert entered_spawn.wait(timeout=5)

        # While _spawn_worker is blocked, self._lock must be free for peek_session.
        acquired = sup._lock.acquire(blocking=False)
        try:
            assert acquired, "self._lock must not be held during _spawn_worker"
        finally:
            if acquired:
                sup._lock.release()
        assert sup.peek_session("existing") is existing

        release_spawn.set()
        t.join(timeout=5)
        assert len(result_holder) == 1
        assert result_holder[0].session_id == "b"
    finally:
        restore()


def test_two_phase_slot_reservation_enforces_max_workers_and_releases_on_error(tmp_path):
    sample_a = tmp_path / "a.bin"
    sample_b = tmp_path / "b.bin"
    sample_a.write_bytes(b"a")
    sample_b.write_bytes(b"b")

    entered_spawn = Event()
    release_spawn = Event()
    spawn_count = 0
    fail_first = True

    class _SlotSupervisor(_FakeSupervisor):
        def __init__(self):
            super().__init__()
            self.max_workers = 1

        def _spawn_worker(self):
            nonlocal spawn_count, fail_first
            spawn_count += 1
            if fail_first:
                entered_spawn.set()
                assert release_spawn.wait(timeout=5)
                fail_first = False
                raise RuntimeError("spawn exploded")
            return super()._spawn_worker()

    restore = _patch_discovery(instances=[], probe=False)
    try:
        sup = _SlotSupervisor()
        errors: list[Exception] = []

        def open_a():
            try:
                sup.open_session(str(sample_a), session_id="a")
            except Exception as exc:
                errors.append(exc)

        t = Thread(target=open_a)
        t.start()
        assert entered_spawn.wait(timeout=5)

        # Slot is reserved even before worker finishes spawning.
        assert sup._pending_worker_spawns == 1
        with pytest.raises(RuntimeError, match="Maximum idalib worker count reached"):
            sup.open_session(str(sample_b), session_id="b")
        assert spawn_count == 1

        release_spawn.set()
        t.join(timeout=5)
        assert len(errors) == 1 and "spawn exploded" in str(errors[0])
        assert sup._pending_worker_spawns == 0

        # After failed spawn releases slot, subsequent open succeeds.
        session_b = sup.open_session(str(sample_b), session_id="b")
        assert session_b.session_id == "b"
        assert sup._pending_worker_spawns == 0
    finally:
        restore()


def test_per_path_single_flight_deduplicates_concurrent_opens(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")

    entered_open = Event()
    release_open = Event()
    spawn_calls = 0

    class _SingleFlightSupervisor(_FakeSupervisor):
        def _spawn_worker(self):
            nonlocal spawn_calls
            spawn_calls += 1
            return super()._spawn_worker()

        def call_worker_tool(self, worker, name, arguments=None, *, timeout=None):
            if name == "idb_open":
                entered_open.set()
                assert release_open.wait(timeout=5)
            return super().call_worker_tool(worker, name, arguments, timeout=timeout)

    restore = _patch_discovery(instances=[], probe=False)
    try:
        sup = _SingleFlightSupervisor()
        results: list[supmod.WorkerSession] = []

        t1 = Thread(target=lambda: results.append(sup.open_session(str(sample), session_id="s1")))
        t1.start()
        assert entered_open.wait(timeout=5)

        t2 = Thread(target=lambda: results.append(sup.open_session(str(sample), session_id="s2")))
        t2.start()

        # Give t2 a moment to block on _opening_paths event, then release t1.
        supmod.time.sleep(0.05)
        release_open.set()
        t1.join(timeout=5)
        t2.join(timeout=5)

        assert len(results) == 2
        assert results[0] is results[1]
        assert spawn_calls == 1
        assert len(sup.opened) == 1
        assert sup._opening_paths == {}
    finally:
        restore()


def test_schema_spawn_event_deduplicates_concurrent_schema_queries():
    entered_spawn = Event()
    release_spawn = Event()
    spawn_calls = 0

    class _SchemaSupervisor(_FakeSupervisor):
        def _spawn_worker(self):
            nonlocal spawn_calls
            spawn_calls += 1
            entered_spawn.set()
            assert release_spawn.wait(timeout=5)
            return super()._spawn_worker()

    sup = _SchemaSupervisor()
    results: list[supmod.WorkerSession] = []

    t1 = Thread(target=lambda: results.append(sup._schema_or_idle_worker()))
    t1.start()
    assert entered_spawn.wait(timeout=5)

    t2 = Thread(target=lambda: results.append(sup._schema_or_idle_worker()))
    t2.start()
    supmod.time.sleep(0.05)
    release_spawn.set()
    t1.join(timeout=5)
    t2.join(timeout=5)

    assert len(results) == 2
    assert results[0] is results[1]
    assert spawn_calls == 1
    assert sup._schema_spawn_event is None


def test_cas_eviction_preserves_newer_session_after_unlocked_probe(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    resolved = str(sample.resolve())

    stale = supmod.WorkerSession(
        session_id="shared",
        input_path=resolved,
        filename="sample.bin",
        process=_DeadProcess(),
    )
    fresh = supmod.WorkerSession(
        session_id="shared",
        input_path=resolved,
        filename="sample.bin",
        process=_FakeProcess(),
    )

    class _CasSupervisor(_FakeSupervisor):
        def _session_is_usable(self, session):
            if session is stale:
                # While probing stale outside self._lock, another thread replaces it.
                with self._lock:
                    self._register_session_locked(fresh, resolved)
                return False
            return True

    sup = _CasSupervisor()
    with sup._lock:
        sup._register_session_locked(stale, resolved)

    assert sup._check_existing_path_session(resolved) is None
    # CAS eviction must NOT have removed `fresh`.
    assert sup.sessions.get("shared") is fresh


def test_shutdown_gen_terminates_late_spawn_without_registering(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")

    entered_spawn = Event()
    release_spawn = Event()
    spawned: list[supmod.WorkerSession] = []

    class _LateSpawnSupervisor(_FakeSupervisor):
        def _spawn_worker(self):
            entered_spawn.set()
            assert release_spawn.wait(timeout=5)
            worker = super()._spawn_worker()
            spawned.append(worker)
            return worker

    restore = _patch_discovery(instances=[], probe=False)
    try:
        sup = _LateSpawnSupervisor()
        errors: list[Exception] = []

        def run_open():
            try:
                sup.open_session(str(sample), session_id="late")
            except Exception as exc:
                errors.append(exc)

        t = Thread(target=run_open)
        t.start()
        assert entered_spawn.wait(timeout=5)

        sup.shutdown()
        release_spawn.set()
        t.join(timeout=5)

        assert len(errors) == 1
        assert "shut down" in str(errors[0]).lower()
        assert sup.sessions == {}
        assert sup.path_to_session == {}
        assert sup._pending_worker_spawns == 0
        assert len(spawned) == 1
        assert spawned[0].process.returncode == 0
    finally:
        restore()


def test_prune_dead_worker_sessions_locked_does_not_terminate_under_lock(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    terminated_under_lock: list[bool] = []

    class _PruneCheckSupervisor(_FakeSupervisor):
        def _terminate_worker(self, worker):
            # In another thread, try acquiring self._lock; if held by caller, acquire fails.
            held = [False]

            def probe_lock():
                acq = self._lock.acquire(blocking=False)
                if acq:
                    self._lock.release()
                else:
                    held[0] = True

            th = Thread(target=probe_lock)
            th.start()
            th.join(timeout=5)
            terminated_under_lock.append(held[0])
            super()._terminate_worker(worker)

    sup = _PruneCheckSupervisor()
    dead = supmod.WorkerSession(
        session_id="dead",
        input_path=str(sample.resolve()),
        filename="sample.bin",
        process=_DeadProcess(),
        backend="worker",
        owned=True,
    )
    with sup._lock:
        sup._register_session_locked(dead, str(sample.resolve()))

    worker = sup._allocate_worker()
    try:
        assert worker is not None
        assert "dead" not in sup.sessions
        assert terminated_under_lock == [False]
    finally:
        sup._release_worker_slot()


def test_supervisor_resources_list_and_templates_rewrite_to_database_scoped(tmp_path):
    class _ResourceSupervisor(_FakeSupervisor):
        def _worker_rpc(self, worker, payload, *, timeout=None):
            method = payload.get("method")
            if method == "resources/list":
                return {
                    "jsonrpc": "2.0",
                    "id": payload.get("id"),
                    "result": {
                        "resources": [
                            {
                                "uri": "ida://idb/metadata",
                                "name": "idb_metadata_resource",
                                "description": "Metadata",
                                "mimeType": "application/json",
                            }
                        ]
                    },
                }
            if method == "resources/templates/list":
                return {
                    "jsonrpc": "2.0",
                    "id": payload.get("id"),
                    "result": {
                        "resourceTemplates": [
                            {
                                "uriTemplate": "ida://struct/{name}",
                                "name": "struct_name_resource",
                                "description": "Struct",
                                "mimeType": "application/json",
                            }
                        ]
                    },
                }
            return super()._worker_rpc(worker, payload, timeout=timeout)

    sample1 = tmp_path / "alpha.bin"
    sample2 = tmp_path / "beta.bin"
    sample1.write_bytes(b"a")
    sample2.write_bytes(b"b")

    sup = _ResourceSupervisor()
    old_supervisor = supmod.supervisor
    supmod.supervisor = sup
    try:
        # With 0 open sessions: resources/list only lists local ida://databases,
        # while resources/templates/list exposes database-scoped templates for both
        # static and parameterized worker resources.
        res_empty = supmod._handle_resources_list({"jsonrpc": "2.0", "id": 1, "method": "resources/list"})
        assert res_empty is not None
        assert [r["uri"] for r in res_empty["result"]["resources"]] == ["ida://databases"]

        tmpl_resp = supmod._handle_resource_templates_list(
            {"jsonrpc": "2.0", "id": 2, "method": "resources/templates/list"}
        )
        assert tmpl_resp is not None
        template_uris = [t["uriTemplate"] for t in tmpl_resp["result"]["resourceTemplates"]]
        assert "ida://idb/metadata?database={database}" in template_uris
        assert "ida://struct/{name}?database={database}" in template_uris

        # Open two sessions and verify concrete database-scoped URIs are advertised.
        sup.open_session(str(sample1), session_id="alpha")
        sup.open_session(str(sample2), session_id="beta")
        res_open = supmod._handle_resources_list({"jsonrpc": "2.0", "id": 3, "method": "resources/list"})
        assert res_open is not None
        uris = [r["uri"] for r in res_open["result"]["resources"]]
        assert "ida://databases" in uris
        assert "ida://idb/metadata?database=alpha" in uris
        assert "ida://idb/metadata?database=beta" in uris
    finally:
        supmod.supervisor = old_supervisor


def test_supervisor_resources_read_routes_and_returns_minus_32002(tmp_path):
    class _ResourceReadSupervisor(_FakeSupervisor):
        def __init__(self):
            super().__init__()
            self.read_calls: list[tuple[str, str]] = []
            self.fail_next = False

        def _worker_rpc(self, worker, payload, *, timeout=None):
            if payload.get("method") == "resources/read":
                uri = payload["params"]["uri"]
                self.read_calls.append((worker.session_id, uri))
                if self.fail_next:
                    self.fail_next = False
                    raise ConnectionResetError("worker disconnected after send")
                if uri == "ida://idb/metadata":
                    return {
                        "jsonrpc": "2.0",
                        "id": payload.get("id"),
                        "result": {
                            "contents": [
                                {
                                    "uri": uri,
                                    "mimeType": "application/json",
                                    "text": json.dumps({"session": worker.session_id}),
                                }
                            ]
                        },
                    }
                if uri == "ida://struct/Foo":
                    return {
                        "jsonrpc": "2.0",
                        "id": payload.get("id"),
                        "result": {
                            "contents": [
                                {
                                    "uri": uri,
                                    "mimeType": "application/json",
                                    "text": json.dumps({"name": "Foo", "db": worker.session_id}),
                                }
                            ]
                        },
                    }
                return {
                    "jsonrpc": "2.0",
                    "id": payload.get("id"),
                    "error": {
                        "code": -32002,
                        "message": f"Resource not found: {uri}",
                        "data": {"uri": uri},
                    },
                }
            return super()._worker_rpc(worker, payload, timeout=timeout)

    sample1 = tmp_path / "one.bin"
    sample2 = tmp_path / "two.bin"
    sample1.write_bytes(b"1")
    sample2.write_bytes(b"2")

    sup = _ResourceReadSupervisor()
    old_supervisor = supmod.supervisor
    supmod.supervisor = sup
    try:
        # Local ida://databases works with 0 open sessions
        local_resp = supmod._handle_resources_read(
            {"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": "ida://databases"}}
        )
        assert local_resp is not None
        assert "result" in local_resp
        assert local_resp["result"]["contents"][0]["uri"] == "ida://databases"

        # No open sessions -> -32002 with data.uri
        no_db = supmod._handle_resources_read(
            {"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": "ida://idb/metadata"}}
        )
        assert no_db is not None
        assert no_db["error"]["code"] == -32002
        assert no_db["error"]["data"]["uri"] == "ida://idb/metadata"

        # Invalid scheme -> -32002 with data.uri
        bad_scheme = supmod._handle_resources_read(
            {"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": "http://example.com/x"}}
        )
        assert bad_scheme is not None
        assert bad_scheme["error"]["code"] == -32002
        assert bad_scheme["error"]["data"]["uri"] == "http://example.com/x"

        # Single open session allows unscoped URI and explicit ?database= / ida://db/
        sup.open_session(str(sample1), session_id="one")

        unscoped = supmod._handle_resources_read(
            {"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {"uri": "ida://idb/metadata"}}
        )
        assert unscoped is not None
        assert json.loads(unscoped["result"]["contents"][0]["text"]) == {"session": "one"}
        assert unscoped["result"]["contents"][0]["uri"] == "ida://idb/metadata"

        scoped_q = supmod._handle_resources_read(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "resources/read",
                "params": {"uri": "ida://struct/Foo?database=one"},
            }
        )
        assert scoped_q is not None
        assert scoped_q["result"]["contents"][0]["uri"] == "ida://struct/Foo?database=one"
        assert json.loads(scoped_q["result"]["contents"][0]["text"]) == {"name": "Foo", "db": "one"}

        scoped_path = supmod._handle_resources_read(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "resources/read",
                "params": {"uri": "ida://db/one/idb/metadata"},
            }
        )
        assert scoped_path is not None
        assert scoped_path["result"]["contents"][0]["uri"] == "ida://db/one/idb/metadata"
        assert json.loads(scoped_path["result"]["contents"][0]["text"]) == {"session": "one"}

        # Unknown resource on worker -> -32002 with original requested URI in data.uri
        missing_res = supmod._handle_resources_read(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "resources/read",
                "params": {"uri": "ida://does-not-exist?database=one"},
            }
        )
        assert missing_res is not None
        assert missing_res["error"]["code"] == -32002
        assert missing_res["error"]["data"]["uri"] == "ida://does-not-exist?database=one"

        # Missing database -> -32002 with data.uri
        missing_db = supmod._handle_resources_read(
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "resources/read",
                "params": {"uri": "ida://idb/metadata?database=ghost"},
            }
        )
        assert missing_db is not None
        assert missing_db["error"]["code"] == -32002
        assert missing_db["error"]["data"]["uri"] == "ida://idb/metadata?database=ghost"

        # Empty explicit ?database= -> -32002 with data.uri (does not fall back)
        empty_db = supmod._handle_resources_read(
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "resources/read",
                "params": {"uri": "ida://idb/metadata?database="},
            }
        )
        assert empty_db is not None
        assert empty_db["error"]["code"] == -32002
        assert empty_db["error"]["data"]["uri"] == "ida://idb/metadata?database="

        # Transport error after dispatch -> -32002 and NO auto-retry
        calls_before = len(sup.read_calls)
        sup.fail_next = True
        failed_rpc = supmod._handle_resources_read(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "resources/read",
                "params": {"uri": "ida://idb/metadata?database=one"},
            }
        )
        assert failed_rpc is not None
        assert failed_rpc["error"]["code"] == -32002
        assert failed_rpc["error"]["data"]["uri"] == "ida://idb/metadata?database=one"
        assert len(sup.read_calls) == calls_before + 1

        # Multiple open sessions: unscoped URI is ambiguous (-32002), explicit ?database= routes cleanly
        sup.open_session(str(sample2), session_id="two")
        ambiguous = supmod._handle_resources_read(
            {"jsonrpc": "2.0", "id": 11, "method": "resources/read", "params": {"uri": "ida://idb/metadata"}}
        )
        assert ambiguous is not None
        assert ambiguous["error"]["code"] == -32002
        assert ambiguous["error"]["data"]["uri"] == "ida://idb/metadata"

        routed_two = supmod._handle_resources_read(
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "resources/read",
                "params": {"uri": "ida://idb/metadata?database=two"},
            }
        )
        assert routed_two is not None
        assert json.loads(routed_two["result"]["contents"][0]["text"]) == {"session": "two"}
    finally:
        supmod.supervisor = old_supervisor


