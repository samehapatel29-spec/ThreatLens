import atexit
import logging
import math
import multiprocessing
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Callable

import joblib
import pandas as pd

from backend.feature_extraction import FEATURE_NAMES, extract_features


logger = logging.getLogger("threatlens.predict")

REPO_ROOT = Path(__file__).resolve().parent.parent
MODEL_PATH = REPO_ROOT / "models" / "phishing_model.joblib"
MODEL_VERSION_RE = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")

DEFAULT_INFERENCE_TIMEOUT_SECONDS = 10.0
INFERENCE_TIMEOUT_ENV_VAR = "THREATLENS_INFERENCE_TIMEOUT_SECONDS"
_WORKER_STOP_GRACE_SECONDS = 0.5

_CACHE_LOCK = threading.Lock()
_cached_artifact: dict[str, Any] | None = None
_cached_model_path: Path | None = None


def validate_model_version(version: Any) -> str:
    """Validate and normalize an explicit model version identifier."""
    if not isinstance(version, str):
        raise ValueError("Model version must be a string.")

    normalized = version.strip()
    if not MODEL_VERSION_RE.match(normalized):
        raise ValueError(
            "Invalid model version. Use 1-64 characters containing only "
            "letters, digits, '.', '_', or '-'."
        )
    return normalized


def clear_model_cache() -> None:
    """Clear the lazily loaded model artifact cache (useful for tests/reloads)."""
    global _cached_artifact, _cached_model_path
    with _CACHE_LOCK:
        _cached_artifact = None
        _cached_model_path = None


def _validate_artifact(saved_data: Any) -> dict[str, Any]:
    if not isinstance(saved_data, dict):
        raise ValueError("Invalid model artifact: expected a dictionary.")

    if "model" not in saved_data or "feature_names" not in saved_data:
        raise ValueError(
            "Invalid model artifact: missing required 'model' or 'feature_names' key."
        )

    feature_names = saved_data["feature_names"]
    if not isinstance(feature_names, (list, tuple)):
        raise ValueError(
            "Invalid model artifact: 'feature_names' must be a list or tuple."
        )

    if list(feature_names) != list(FEATURE_NAMES):
        raise ValueError(
            "Invalid model artifact: 'feature_names' do not match expected FEATURE_NAMES."
        )

    model = saved_data["model"]
    if not callable(getattr(model, "predict", None)):
        raise ValueError("Invalid model artifact: estimator missing callable 'predict'.")

    if not callable(getattr(model, "predict_proba", None)):
        raise ValueError(
            "Invalid model artifact: estimator missing callable 'predict_proba'."
        )

    if not hasattr(model, "classes_"):
        raise ValueError("Invalid model artifact: estimator missing 'classes_' attribute.")

    try:
        classes = list(model.classes_)
    except TypeError as error:
        raise ValueError(
            "Invalid model artifact: 'classes_' must be iterable."
        ) from error

    class_index = next(
        (
            index
            for index, label in enumerate(classes)
            if not isinstance(label, bool) and label == 1
        ),
        None,
    )
    if class_index is None:
        raise ValueError("Invalid model artifact: class label 1 is missing.")

    artifact: dict[str, Any] = {
        "model": model,
        "feature_names": list(feature_names),
        "phishing_class_index": class_index,
    }

    model_version = saved_data.get("model_version")
    if isinstance(model_version, str):
        normalized_version = model_version.strip()
        if MODEL_VERSION_RE.match(normalized_version):
            artifact["model_version"] = normalized_version

    return artifact


def _load_model_artifact() -> dict[str, Any]:
    global _cached_artifact, _cached_model_path

    with _CACHE_LOCK:
        if _cached_artifact is not None and _cached_model_path == MODEL_PATH:
            return _cached_artifact

        if not MODEL_PATH.exists():
            raise FileNotFoundError(
                "Trained model not found. Train the model first."
            )

        saved_data = joblib.load(MODEL_PATH)
        artifact = _validate_artifact(saved_data)

        _cached_artifact = artifact
        _cached_model_path = MODEL_PATH
        return artifact


def predict_url(url):

    if not url or not url.strip():
        raise ValueError("Please provide a valid URL.")

    # Lazily load and validate cached model artifact
    artifact = _load_model_artifact()

    model = artifact["model"]
    feature_names = artifact["feature_names"]
    phishing_class_index = artifact["phishing_class_index"]

    # Extract features from submitted URL
    features = extract_features(url)

    # Convert features into a DataFrame
    input_data = pd.DataFrame(
        [features],
        columns=feature_names
    )

    # Predict URL category
    prediction = int(model.predict(input_data)[0])

    # Get model probability
    probabilities = model.predict_proba(input_data)[0]
    phishing_probability = float(probabilities[phishing_class_index])

    if prediction == 1:
        result = "Phishing"
    else:
        result = "No threat detected"

    response = {
        "prediction": prediction,
        "result": result,
        "phishing_probability": phishing_probability,
    }

    if "model_version" in artifact:
        response["model_version"] = artifact["model_version"]

    return response


def parse_inference_timeout(raw_value: str) -> float:
    """Parse and strictly validate a positive finite timeout in seconds."""
    if not isinstance(raw_value, str) or not raw_value.strip():
        raise ValueError("Inference timeout must be a non-empty positive number.")
    try:
        timeout = float(raw_value.strip())
    except ValueError as error:
        raise ValueError("Inference timeout must be a valid number.") from error
    if not math.isfinite(timeout) or timeout <= 0.0:
        raise ValueError("Inference timeout must be a finite number greater than 0.")
    return timeout


def get_inference_timeout_seconds() -> float:
    """Read THREATLENS_INFERENCE_TIMEOUT_SECONDS, falling back safely to 10.0s."""
    raw_value = os.getenv(INFERENCE_TIMEOUT_ENV_VAR)
    if raw_value is None or not raw_value.strip():
        return DEFAULT_INFERENCE_TIMEOUT_SECONDS
    try:
        return parse_inference_timeout(raw_value)
    except ValueError:
        logger.warning(
            "Invalid %s configuration; falling back to default %.1fs.",
            INFERENCE_TIMEOUT_ENV_VAR,
            DEFAULT_INFERENCE_TIMEOUT_SECONDS,
        )
        return DEFAULT_INFERENCE_TIMEOUT_SECONDS


def _inference_worker(conn: Any) -> None:
    """Persistent child-process loop that caches the model and runs predict_url()."""
    global MODEL_PATH
    try:
        while True:
            try:
                message = conn.recv()
            except EOFError:
                break

            if not isinstance(message, tuple) or len(message) != 2:
                conn.send(("error", "ValueError"))
                continue

            url, model_path_str = message
            if model_path_str is None:
                break

            try:
                target_path = Path(model_path_str)
                if MODEL_PATH != target_path:
                    MODEL_PATH = target_path
                result = predict_url(url)
                conn.send(("ok", result))
            except FileNotFoundError:
                conn.send(("file_not_found",))
            except Exception as error:
                # Send only exception class name — never raw URLs or tracebacks.
                conn.send(("error", type(error).__name__))
    finally:
        try:
            conn.close()
        except OSError:
            pass


class PersistentInferenceRunner:
    """Runs inference in a single persistent child process with hard-kill timeouts.

    - Preserves joblib model caching inside the child process across requests.
    - Guarantees hard termination (terminate/kill) on timeout so stuck inference
      does not keep running in the background.
    - Bounds concurrency to one active worker process without spawning uncontrolled
      workers under concurrent load.
    """

    def __init__(self, worker_fn: Callable[[Any], None] = _inference_worker) -> None:
        self._worker_fn = worker_fn
        self._ctx = multiprocessing.get_context("spawn")
        self._lock = threading.Lock()
        self._process: Any = None
        self._conn: Any = None

    def _start_worker_locked(self) -> None:
        if self._process is not None and self._process.is_alive() and self._conn is not None:
            return
        self._stop_worker_locked()
        parent_conn, child_conn = self._ctx.Pipe(duplex=True)
        process: Any = None
        try:
            process = self._ctx.Process(
                target=self._worker_fn,
                args=(child_conn,),
                daemon=True,
            )
            process.start()
        except BaseException:
            try:
                child_conn.close()
            except OSError:
                pass
            try:
                parent_conn.close()
            except OSError:
                pass
            if process is not None:
                try:
                    if process.is_alive():
                        process.terminate()
                        process.join(timeout=_WORKER_STOP_GRACE_SECONDS)
                    if process.is_alive():
                        process.kill()
                        process.join(timeout=_WORKER_STOP_GRACE_SECONDS)
                    if not process.is_alive():
                        process.close()
                except (OSError, ValueError):
                    pass
            raise
        try:
            child_conn.close()
        except OSError:
            pass
        self._process = process
        self._conn = parent_conn

    def _stop_worker_locked(self) -> None:
        conn = self._conn
        process = self._process
        self._conn = None
        self._process = None

        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass

        if process is not None:
            if process.is_alive():
                try:
                    process.terminate()
                except OSError:
                    pass
                process.join(timeout=_WORKER_STOP_GRACE_SECONDS)
            if process.is_alive():
                try:
                    process.kill()
                except OSError:
                    pass
                process.join(timeout=_WORKER_STOP_GRACE_SECONDS)
            if not process.is_alive():
                try:
                    process.close()
                except (OSError, ValueError):
                    pass

    def run(
        self,
        url: str,
        model_path: Path,
        timeout_seconds: float,
    ) -> dict[str, Any]:
        if not math.isfinite(timeout_seconds) or timeout_seconds <= 0.0:
            raise ValueError("timeout_seconds must be a finite number greater than 0.")

        deadline = time.monotonic() + timeout_seconds
        acquired = self._lock.acquire(timeout=timeout_seconds)
        if not acquired:
            raise TimeoutError("Inference worker busy; request timed out.")

        try:
            self._start_worker_locked()
            conn = self._conn
            if conn is None:
                raise RuntimeError("Inference worker failed to start.")

            conn.send((url, str(model_path)))

            remaining = deadline - time.monotonic()
            if remaining <= 0.0 or not conn.poll(remaining):
                self._stop_worker_locked()
                raise TimeoutError("Inference exceeded configured timeout.")

            reply = conn.recv()
        except TimeoutError:
            raise
        except (EOFError, BrokenPipeError, OSError) as error:
            self._stop_worker_locked()
            raise RuntimeError("Inference worker connection failed.") from error
        finally:
            self._lock.release()

        if not isinstance(reply, tuple) or not reply:
            raise RuntimeError("Inference worker returned an invalid message.")

        status = reply[0]
        if status == "ok" and len(reply) == 2:
            return reply[1]
        if status == "file_not_found":
            raise FileNotFoundError("Trained model not found. Train the model first.")
        if status == "error" and len(reply) == 2:
            raise RuntimeError(f"Inference failed ({reply[1]}).")
        raise RuntimeError("Inference worker returned an unrecognized response.")

    def shutdown(self) -> None:
        with self._lock:
            self._stop_worker_locked()

    def current_pid(self) -> int | None:
        process = self._process
        if process is None or not process.is_alive():
            return None
        return process.pid


_default_runner = PersistentInferenceRunner()
atexit.register(_default_runner.shutdown)


def shutdown_inference_worker() -> None:
    """Terminate the persistent inference worker process cleanly."""
    _default_runner.shutdown()


def predict_url_with_timeout(
    url: str,
    timeout_seconds: float | None = None,
) -> dict[str, Any]:
    """Run URL prediction in the persistent worker process with a hard timeout."""
    if not url or not url.strip():
        raise ValueError("Please provide a valid URL.")

    if not MODEL_PATH.exists():
        raise FileNotFoundError("Trained model not found. Train the model first.")

    effective_timeout = (
        get_inference_timeout_seconds()
        if timeout_seconds is None
        else timeout_seconds
    )
    return _default_runner.run(url, MODEL_PATH, effective_timeout)
