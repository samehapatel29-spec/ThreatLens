import re
import threading
from pathlib import Path
from typing import Any

import joblib
import pandas as pd

from backend.feature_extraction import FEATURE_NAMES, extract_features


REPO_ROOT = Path(__file__).resolve().parent.parent
MODEL_PATH = REPO_ROOT / "models" / "phishing_model.joblib"
MODEL_VERSION_RE = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")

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
