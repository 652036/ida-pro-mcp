import heapq
import itertools
import logging
import queue
import functools
import os
import sys
import threading
import time
from typing import Callable
import idaapi
import ida_kernwin
import idc
from .mainthread import PumpBusyError, get_pump
from .rpc import McpToolError
from .zeromcp.jsonrpc import get_current_cancel_event, RequestCancelledError

# ============================================================================
# IDA Synchronization & Error Handling
# ============================================================================

ida_major, ida_minor = map(int, idaapi.get_kernel_version().split("."))


class IDAError(McpToolError):
    def __init__(self, message: str):
        super().__init__(message)

    @property
    def message(self) -> str:
        return self.args[0]


class IDASyncError(Exception):
    pass


class CancelledError(RequestCancelledError):
    """Raised when a request is cancelled via notifications/cancelled."""

    pass


logger = logging.getLogger(__name__)
_TOOL_TIMEOUT_ENV = "IDA_MCP_TOOL_TIMEOUT_SEC"
_DEFAULT_TOOL_TIMEOUT_SEC = 60.0
# Waiters allow a bit more than the tool's own timeout, so a tool that times
# out reports its own error rather than a generic busy one.
_PUMP_WAIT_SLACK_SEC = 30.0


# Thread-local: while a synchronized tool body is running, holds the monotonic
# deadline (or None if no timeout). Tools can read this to self-monitor and
# return partial results gracefully — useful when sync.py's watchdog-fired
# set_cancelled mechanism races with GIL contention on tight loops.
_deadline_state = threading.local()


class _WatchdogToken:
    __slots__ = ("cancelled", "callback")

    def __init__(self, callback: Callable[[], None]):
        self.cancelled = False
        self.callback = callback


class _DeadlineWatchdog:
    """Single shared daemon thread firing native cancel callbacks at deadlines."""

    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._heap: list[tuple[float, int, _WatchdogToken]] = []
        self._seq = itertools.count()
        self._started = False

    def _ensure_started_locked(self) -> None:
        if not self._started:
            self._started = True
            t = threading.Thread(
                target=self._run,
                name="ida-mcp-watchdog",
                daemon=True,
            )
            t.start()

    def schedule(self, deadline: float, callback: Callable[[], None]) -> _WatchdogToken:
        token = _WatchdogToken(callback)
        with self._cond:
            self._ensure_started_locked()
            prev_earliest = self._heap[0][0] if self._heap else None
            heapq.heappush(self._heap, (deadline, next(self._seq), token))
            if prev_earliest is None or deadline < prev_earliest:
                self._cond.notify()
        return token

    @staticmethod
    def cancel(token: _WatchdogToken) -> None:
        token.cancelled = True

    def _run(self) -> None:
        while True:
            callback: Callable[[], None] | None = None
            with self._cond:
                while self._heap and self._heap[0][2].cancelled:
                    heapq.heappop(self._heap)
                if not self._heap:
                    self._cond.wait()
                    continue
                next_deadline, _, token = self._heap[0]
                remaining = next_deadline - time.monotonic()
                if remaining > 0:
                    self._cond.wait(timeout=remaining)
                    continue
                heapq.heappop(self._heap)
                if not token.cancelled:
                    callback = token.callback
            if callback is not None:
                try:
                    callback()
                except Exception:
                    logger.debug("Watchdog callback error", exc_info=True)


_WATCHDOG = _DeadlineWatchdog()


def get_tool_deadline() -> float | None:
    """Return the monotonic deadline for the current tool call, or None.

    Only meaningful inside an @idasync function body. Tools that walk
    large structures can check `time.monotonic() >= get_tool_deadline()`
    to bail cleanly without depending on the global cancel flag.
    """
    return getattr(_deadline_state, "deadline", None)


def _get_tool_timeout_seconds() -> float:
    value = os.getenv(_TOOL_TIMEOUT_ENV, "").strip()
    if value == "":
        return _DEFAULT_TOOL_TIMEOUT_SEC
    try:
        return float(value)
    except ValueError:
        return _DEFAULT_TOOL_TIMEOUT_SEC


call_stack = queue.LifoQueue()

# Thread-local: while a synchronized tool body is running, holds the batch
# value that was in effect *before* the sync wrapper bumped it to 1. Tools
# decorated with @keep_batch read this via get_pre_call_batch() so they can
# restore the caller's original state — not assume a hard-coded default.
_sync_state = threading.local()


def get_pre_call_batch() -> int | None:
    """Return the pre-call batch state, or None if not inside a sync body.

    Only meaningful inside a @idasync function body — outside of that the
    sync wrapper isn't tracking anything. Tools using @keep_batch should
    read this and pass it to whatever asynchronous restorer they install,
    so the original batch state is preserved across the deferred work.
    """
    return getattr(_sync_state, "pre_call_batch", None)


def _sync_wrapper(ff, keep_batch=False):
    """Call a function ff with a specific IDA safety_mode.

    If keep_batch=True and ff() returns successfully, batch mode is left on
    after the wrapper exits. The decorated function is responsible for
    arranging restoration (typically via a DBG_Hooks callback) so that any
    asynchronous work scheduled by ff() — e.g. start_process triggering a
    "matching executable names" dialog after we exit execute_sync — runs
    while batch mode is still on. On exception, batch mode is always
    restored before re-raising.

    The pre-call batch state is exposed to ff() via get_pre_call_batch()
    so tools can capture it (typically at hook-install time) and restore
    the caller's original state instead of hard-coding a default.
    """

    res_container = queue.Queue()

    def runned():
        if not call_stack.empty():
            # Non-blocking: a concurrent reentrant @idasync call from
            # within another tool's ff() on the same main thread may
            # have drained the queue between empty() and get().
            try:
                last_func_name = call_stack.get_nowait()
            except queue.Empty:
                last_func_name = "<empty>"
            # Hand the error back through res_container rather than raising.
            # execute_sync() discards exceptions escaping the callback, so a
            # raise here leaves res_container empty and the requesting thread
            # blocked forever on the res_container.get() below (issue #217).
            res_container.put(IDASyncError(
                f"Call stack is not empty while calling the function "
                f"{ff.__name__} from {last_func_name}"
            ))
            return

        call_stack.put((ff.__name__))
        # Enable batch mode for all synchronized operations
        old_batch = idc.batch(1)
        prev_pre_call = getattr(_sync_state, "pre_call_batch", None)
        _sync_state.pre_call_batch = old_batch
        completed = False
        try:
            res_container.put(ff())
            completed = True
        except Exception as x:
            res_container.put(x)
        finally:
            if not (completed and keep_batch):
                idc.batch(old_batch)
            _sync_state.pre_call_batch = prev_pre_call
            # Non-blocking: a reentrant @idasync invoked synchronously
            # inside ff() may have already popped our entry. Default
            # block=True would freeze the IDA main thread on an empty
            # queue and hang every subsequent @idasync call.
            try:
                call_stack.get_nowait()
            except queue.Empty:
                pass

    idaapi.execute_sync(runned, idaapi.MFF_WRITE)
    res = res_container.get()
    if isinstance(res, Exception):
        raise res
    return res


def _normalize_timeout(value: object) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def sync_wrapper(
    ff,
    timeout_override: float | None = None,
    keep_batch: bool = False,
    cancel_event: "threading.Event | None" = None,
):
    """Wrapper to enable timeout and cancellation during IDA synchronization.

    Note: Batch mode is now handled in _sync_wrapper to ensure it's always
    applied consistently for all synchronized operations. Pass keep_batch=True
    to opt out of the post-call batch restore (see _sync_wrapper docstring).

    `cancel_event` is passed explicitly when the body runs on the main-thread
    pump rather than the requesting thread, where the thread-local is absent.
    """
    if cancel_event is None:
        cancel_event = get_current_cancel_event()

    timeout = timeout_override
    if timeout is None:
        timeout = _get_tool_timeout_seconds()
    if timeout > 0 or cancel_event is not None:

        def timed_ff():
            # Calculate deadline when execution starts on IDA main thread,
            # not when the request was queued (avoids stale deadlines)
            deadline = time.monotonic() + timeout if timeout > 0 else None

            # Native cancellation: clear any stale flag and schedule a
            # set_cancelled() at the deadline on the shared watchdog thread.
            # Many IDA SDK calls (ida_search.find_*, ida_bytes.find_bytes/bin_search,
            # ida_hexrays.decompile*, ida_strlist.build_strlist,
            # ida_auto.auto_wait) poll user_cancelled() and bail with
            # BADADDR / MERR_CANCELED within one poll cycle, freeing the
            # main thread instead of running to natural completion.
            # set_cancelled() is THREAD_SAFE so firing it from the watchdog
            # thread is safe.
            if cancel_event is not None and cancel_event.is_set():
                raise CancelledError("Request was cancelled")

            ida_kernwin.clr_cancelled()
            cancel_fired_at: list[float | None] = [None]
            watchdog_token: _WatchdogToken | None = None
            if deadline is not None:
                def _fire_native_cancel():
                    cancel_fired_at[0] = time.monotonic()
                    ida_kernwin.set_cancelled()

                watchdog_token = _WATCHDOG.schedule(deadline, _fire_native_cancel)

            # Avoid per-frame sys.setprofile overhead on fast tool calls.
            # Only arm active frame profiling when explicitly requested or when
            # a short timeout (<= 1.0s) requires sub-second Python-loop checks.
            use_profile = (
                (deadline is not None and timeout <= 1.0)
                or os.getenv("IDA_MCP_SYNC_PROFILE", "").strip().lower() in ("1", "true", "yes", "on")
            )

            old_profile = None
            if use_profile:
                def profilefunc(frame, event, arg):
                    # Check request-level cancellation first (higher priority)
                    if cancel_event is not None and cancel_event.is_set():
                        raise CancelledError("Request was cancelled")
                    # If native cancel just fired, give the tool a short grace
                    # period to format a partial response rather than racing the
                    # IDASyncError. Beyond that we still raise to bound the
                    # response time.
                    fired_at = cancel_fired_at[0]
                    if fired_at is not None and time.monotonic() < fired_at + 5.0:
                        return
                    if deadline is not None and time.monotonic() >= deadline:
                        raise IDASyncError(f"Tool timed out after {timeout:.2f}s")

                old_profile = sys.getprofile()
                sys.setprofile(profilefunc)

            # Expose the deadline so tool bodies can self-monitor and
            # return partial results gracefully (independent of the watchdog).
            _deadline_state.deadline = deadline
            try:
                result = ff()
                if cancel_event is not None and cancel_event.is_set():
                    raise CancelledError("Request was cancelled")
                return result
            finally:
                if use_profile:
                    sys.setprofile(old_profile)
                if watchdog_token is not None:
                    _WATCHDOG.cancel(watchdog_token)
                # Sticky flag: clear unconditionally so the next tool starts
                # with a clean state. Without this, every subsequent
                # user_cancelled() returns True forever.
                ida_kernwin.clr_cancelled()
                _deadline_state.deadline = None

        timed_ff.__name__ = ff.__name__
        return _sync_wrapper(timed_ff, keep_batch=keep_batch)
    return _sync_wrapper(ff, keep_batch=keep_batch)


def idasync(f):
    """Run the function on the IDA main thread in write mode.

    This is the unified decorator for all IDA synchronization.
    Previously there were separate @idaread and @idawrite decorators,
    but since read-only operations in IDA might actually require write
    access (e.g., decompilation), we now use a single decorator.
    """

    @functools.wraps(f)
    def wrapper(*args, **kwargs):
        ff = functools.partial(f, *args, **kwargs)
        ff.__name__ = f.__name__
        timeout_override = _normalize_timeout(
            getattr(f, "__ida_mcp_timeout_sec__", None)
        )
        keep_batch = bool(getattr(f, "__ida_mcp_keep_batch__", False))

        pump = get_pump()
        if not pump.active or pump.on_main_thread():
            return sync_wrapper(ff, timeout_override, keep_batch=keep_batch)

        # Headless: IDA only runs on the pump thread, so hand the whole
        # synchronized body over and wait for it there.
        cancel_event = get_current_cancel_event()
        timeout = timeout_override
        if timeout is None:
            timeout = _get_tool_timeout_seconds()
        try:
            return pump.submit(
                lambda: sync_wrapper(
                    ff, timeout_override, keep_batch=keep_batch, cancel_event=cancel_event
                ),
                label=f.__name__,
                timeout=(timeout + _PUMP_WAIT_SLACK_SEC) if timeout > 0 else None,
            )
        except PumpBusyError as e:
            raise IDAError(str(e)) from None

    return wrapper


def tool_timeout(seconds: float):
    """Decorator to override per-tool timeout (seconds).

    IMPORTANT: Must be applied BEFORE @idasync (i.e., listed AFTER it)
    so the attribute exists when it captures the function in closure.

    Correct order:
        @tool
        @idasync
        @tool_timeout(90.0)  # innermost
        def my_func(...):
    """

    def decorator(func):
        setattr(func, "__ida_mcp_timeout_sec__", seconds)
        return func

    return decorator


def keep_batch(func):
    """Decorator to skip the sync wrapper's post-call batch-mode restore.

    Apply when the tool schedules asynchronous work that runs on the IDA
    main thread *after* execute_sync exits (e.g. start_process, which
    triggers the "matching executable names" dialog later). The decorated
    function MUST arrange batch-mode restoration itself, typically via a
    DBG_Hooks callback that fires once the asynchronous work has completed,
    so batch mode is not left on indefinitely.

    Same ordering rule as tool_timeout: place AFTER @idasync (innermost).

        @tool
        @idasync
        @keep_batch
        def my_func(...):
    """

    setattr(func, "__ida_mcp_keep_batch__", True)
    return func


def is_window_active():
    """Returns whether IDA is currently active."""
    # Source: https://github.com/OALabs/hexcopy-ida/blob/8b0b2a3021d7dc9010c01821b65a80c47d491b61/hexcopy.py#L30
    using_pyside6 = (ida_major > 9) or (ida_major == 9 and ida_minor >= 2)

    if using_pyside6:
        from PySide6 import QtWidgets
    else:
        from PyQt5 import QtWidgets

    app = QtWidgets.QApplication.instance()
    if app is None:
        return False
    return app.activeWindow() is not None
