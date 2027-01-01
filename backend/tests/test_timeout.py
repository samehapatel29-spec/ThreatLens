import os
import threading
import time
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from backend import main, predict
from backend.predict import (
    DEFAULT_INFERENCE_TIMEOUT_SECONDS,
    INFERENCE_TIMEOUT_ENV_VAR,
    PersistentInferenceRunner,
    get_inference_timeout_seconds,
    parse_inference_timeout,
    shutdown_inference_worker,
)


client = TestClient(main.app)


def _pid_exists(pid: int) -> bool:
    """Safe cross-platform check whether a process ID is still alive.

    Never call os.kill(pid, 0) on Windows (0 is CTRL_C_EVENT on Win32!).
    Uses explicit 64-bit-safe ctypes signatures on Windows.
    """
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        process_query_limited = 0x1000
        still_active = 259
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.GetExitCodeProcess.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.DWORD),
        ]
        kernel32.GetExitCodeProcess.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        handle = kernel32.OpenProcess(process_query_limited, False, pid)
        if not handle:
            return False
        try:
            exit_code = wintypes.DWORD()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return False
            return exit_code.value == still_active
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def _slow_then_fast_worker(conn) -> None:
    """Top-level picklable worker: sleeps when url == 'SLOW', replies immediately otherwise."""
    try:
        while True:
            try:
                message = conn.recv()
            except EOFError:
                break
            url, _ = message
            if url == "SLOW" or "slow.example.test" in str(url):
                time.sleep(10.0)
                conn.send(("ok", {"prediction": 0, "result": "No threat detected", "phishing_probability": 0.1}))
            else:
                conn.send(
                    (
                        "ok",
                        {
                            "prediction": 0,
                            "result": "No threat detected",
                            "phishing_probability": 0.12,
                            "pid": os.getpid(),
                        },
                    )
                )
    finally:
        conn.close()


# --------------------------------------------------
# Configuration Validation
# --------------------------------------------------

def test_default_inference_timeout_is_10_seconds(monkeypatch):
    monkeypatch.delenv(INFERENCE_TIMEOUT_ENV_VAR, raising=False)
    assert DEFAULT_INFERENCE_TIMEOUT_SECONDS == 10.0
    assert get_inference_timeout_seconds() == 10.0


@pytest.mark.parametrize("raw, expected", [("5", 5.0), ("2.5", 2.5), (" 15 ", 15.0)])
def test_valid_inference_timeout_env_parsed(monkeypatch, raw, expected):
    monkeypatch.setenv(INFERENCE_TIMEOUT_ENV_VAR, raw)
    assert parse_inference_timeout(raw) == expected
    assert get_inference_timeout_seconds() == expected


@pytest.mark.parametrize("bad_value", ["", "   ", "0", "-1", "-0.5", "abc", "nan", "inf", "-inf"])
def test_invalid_inference_timeout_rejected_and_falls_back_safely(monkeypatch, bad_value):
    with pytest.raises(ValueError):
        parse_inference_timeout(bad_value)

    monkeypatch.setenv(INFERENCE_TIMEOUT_ENV_VAR, bad_value)
    assert get_inference_timeout_seconds() == DEFAULT_INFERENCE_TIMEOUT_SECONDS


# --------------------------------------------------
# Real Hard-Timeout Process Isolation
# --------------------------------------------------

def test_runner_hard_kills_stuck_worker_and_recovers():
    runner = PersistentInferenceRunner(worker_fn=_slow_then_fast_worker)
    try:
        fast_first = runner.run("https://example.com", Path("unused"), timeout_seconds=5.0)
        first_pid = fast_first["pid"]
        assert _pid_exists(first_pid)

        start = time.monotonic()
        with pytest.raises(TimeoutError):
            runner.run("SLOW", Path("unused"), timeout_seconds=0.4)
        elapsed = time.monotonic() - start
        assert elapsed < 3.0

        # Stuck child process must actually be terminated, not left running.
        assert runner.current_pid() is None
        assert not _pid_exists(first_pid)

        # Next request spawns a fresh worker and succeeds cleanly.
        fast_second = runner.run("https://example.org", Path("unused"), timeout_seconds=5.0)
        assert fast_second["pid"] != first_pid
        assert fast_second["prediction"] == 0
    finally:
        runner.shutdown()


def test_concurrent_requests_share_bounded_single_worker():
    runner = PersistentInferenceRunner(worker_fn=_slow_then_fast_worker)
    try:
        pids: list[int] = []
        errors: list[Exception] = []
        lock = threading.Lock()

        def call_worker():
            try:
                res = runner.run("https://example.com", Path("unused"), timeout_seconds=5.0)
                with lock:
                    pids.append(res["pid"])
            except Exception as error:
                with lock:
                    errors.append(error)

        threads = [threading.Thread(target=call_worker) for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)

        assert not errors
        assert len(pids) == 5
        # All 5 concurrent requests reused the exact same single worker process.
        assert len(set(pids)) == 1
    finally:
        runner.shutdown()


def test_concurrent_request_times_out_when_worker_stuck():
    runner = PersistentInferenceRunner(worker_fn=_slow_then_fast_worker)
    try:
        # Warm worker first so spawn time doesn't skew the short timeout.
        runner.run("https://example.com", Path("unused"), timeout_seconds=5.0)

        outcomes: list[str] = []
        lock = threading.Lock()

        def send_slow():
            try:
                runner.run("SLOW", Path("unused"), timeout_seconds=0.5)
            except TimeoutError:
                with lock:
                    outcomes.append("timeout")

        threads = [threading.Thread(target=send_slow) for _ in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)

        assert outcomes == ["timeout", "timeout", "timeout"]
        assert runner.current_pid() is None
    finally:
        runner.shutdown()


def test_start_worker_failure_cleans_up_pipes_and_process():
    class _FakeConn:
        def __init__(self):
            self.closed = False

        def close(self):
            self.closed = True

    class _FailingProcess:
        def __init__(self):
            self.closed = False

        def start(self):
            raise RuntimeError("spawn failed")

        def is_alive(self):
            return False

        def close(self):
            self.closed = True

    parent_conn = _FakeConn()
    child_conn = _FakeConn()
    failing_process = _FailingProcess()
    runner = PersistentInferenceRunner(worker_fn=_slow_then_fast_worker)

    with (
        patch.object(runner._ctx, "Pipe", return_value=(parent_conn, child_conn)),
        patch.object(runner._ctx, "Process", return_value=failing_process),
    ):
        with pytest.raises(RuntimeError, match="spawn failed"):
            runner.run("https://example.com", Path("unused"), timeout_seconds=5.0)

    assert parent_conn.closed is True
    assert child_conn.closed is True
    assert failing_process.closed is True
    assert runner.current_pid() is None
    assert runner._conn is None
    assert runner._process is None


# --------------------------------------------------
# API Integration With Real Timeout Runner & Model
# --------------------------------------------------

def test_api_returns_unknown_when_real_timeout_occurs(monkeypatch):
    runner = PersistentInferenceRunner(worker_fn=_slow_then_fast_worker)
    try:
        # Warm worker first so spawn latency doesn't consume the short test timeout.
        runner.run("https://example.com", Path("unused"), timeout_seconds=5.0)
        first_pid = runner.current_pid()
        assert first_pid is not None

        monkeypatch.setattr(predict, "_default_runner", runner)
        monkeypatch.setenv(INFERENCE_TIMEOUT_ENV_VAR, "0.4")

        response = client.post(
            "/api/v1/analyze",
            json={"url": "https://slow.example.test/timeout", "client_version": "0.1.0"},
        )

        assert response.status_code == 200
        body = response.json()
        assert body["verdict"] == "UNKNOWN"
        assert body["score"] is None
        assert body["model_version"] == "unavailable"
        assert body["reasons"] == []
        assert runner.current_pid() is None
        assert not _pid_exists(first_pid)
    finally:
        runner.shutdown()


def test_api_invalid_url_rejected_before_worker(monkeypatch):
    runner = PersistentInferenceRunner(worker_fn=_slow_then_fast_worker)
    try:
        monkeypatch.setattr(predict, "_default_runner", runner)
        response = client.post(
            "/api/v1/analyze",
            json={"url": "SLOW", "client_version": "0.1.0"},
        )
        assert response.status_code == 400
        assert runner.current_pid() is None
    finally:
        runner.shutdown()


def test_api_real_inference_completes_through_worker_process():
    if not predict.MODEL_PATH.exists():
        pytest.skip("Trained model artifact not present.")

    try:
        response = client.post(
            "/api/v1/analyze",
            json={"url": "http://192.168.1.1/login", "client_version": "0.1.0"},
        )
        assert response.status_code == 200
        body = response.json()
        assert body["request_id"]
        assert body["verdict"] == "UNKNOWN"
        assert isinstance(body["score"], float)
        assert 0.0 <= body["score"] <= 1.0
        # Existing local artifact lacks model_version metadata.
        assert body["model_version"] == "unverified"
        assert [r["code"] for r in body["reasons"]] == ["IP_HOST", "NO_HTTPS"]
    finally:
        shutdown_inference_worker()
