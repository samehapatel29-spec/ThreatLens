import joblib
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from backend import main, predict, train_model
from backend.feature_extraction import FEATURE_NAMES


client = TestClient(main.app)


class _DummyEstimator:
    def __init__(self, prediction=1, probs=(0.18, 0.82), classes=(0, 1)):
        self._prediction = prediction
        self._probs = probs
        self.classes_ = list(classes)

    def predict(self, X):
        return [self._prediction]

    def predict_proba(self, X):
        return [list(self._probs)]


class _NoPredictEstimator:
    classes_ = [0, 1]

    def predict_proba(self, X):
        return [[0.5, 0.5]]


class _NonCallablePredictEstimator:
    classes_ = [0, 1]
    predict = "not-callable"

    def predict_proba(self, X):
        return [[0.5, 0.5]]


class _NoProbaEstimator:
    classes_ = [0, 1]

    def predict(self, X):
        return [0]


class _NoClassesEstimator:
    def predict(self, X):
        return [0]

    def predict_proba(self, X):
        return [[0.5, 0.5]]


@pytest.fixture(autouse=True)
def _reset_cache():
    predict.clear_model_cache()
    yield
    predict.clear_model_cache()


def _fake_model_path(tmp_path: Path) -> Path:
    path = tmp_path / "phishing_model.joblib"
    path.write_bytes(b"placeholder")
    return path


def _valid_artifact(prediction=1, probs=(0.18, 0.82), classes=(0, 1), model_version=None):
    artifact = {
        "model": _DummyEstimator(prediction=prediction, probs=probs, classes=classes),
        "feature_names": list(FEATURE_NAMES),
    }
    if model_version is not None:
        artifact["model_version"] = model_version
    return artifact


# --------------------------------------------------
# Model Path Resolution
# --------------------------------------------------

def test_model_path_is_repo_root_anchored_and_matches_train_model():
    expected_root = Path(__file__).resolve().parent.parent.parent
    expected_path = expected_root / "models" / "phishing_model.joblib"

    assert predict.MODEL_PATH.is_absolute()
    assert predict.MODEL_PATH == expected_path
    assert train_model.MODEL_PATH == predict.MODEL_PATH


def test_model_path_unaffected_by_working_directory(tmp_path, monkeypatch):
    expected_path = predict.MODEL_PATH
    monkeypatch.chdir(tmp_path)

    assert predict.MODEL_PATH == expected_path


# --------------------------------------------------
# Lazy Loading, Caching & Reset
# --------------------------------------------------

def test_model_is_cached_across_requests(tmp_path, monkeypatch):
    fake_path = _fake_model_path(tmp_path)
    monkeypatch.setattr(predict, "MODEL_PATH", fake_path)

    with patch("backend.predict.joblib.load", return_value=_valid_artifact()) as mock_load:
        first = predict.predict_url("https://example.com/login")
        second = predict.predict_url("https://example.org/home")

    assert mock_load.call_count == 1
    assert first["prediction"] == 1
    assert second["prediction"] == 1


def test_clear_model_cache_forces_reload(tmp_path, monkeypatch):
    fake_path = _fake_model_path(tmp_path)
    monkeypatch.setattr(predict, "MODEL_PATH", fake_path)

    with patch("backend.predict.joblib.load", return_value=_valid_artifact()) as mock_load:
        predict.predict_url("https://example.com")
        predict.clear_model_cache()
        predict.predict_url("https://example.com")

    assert mock_load.call_count == 2


# --------------------------------------------------
# Missing Model File
# --------------------------------------------------

def test_missing_model_raises_file_not_found(tmp_path, monkeypatch):
    missing = tmp_path / "does_not_exist.joblib"
    monkeypatch.setattr(predict, "MODEL_PATH", missing)

    with pytest.raises(FileNotFoundError):
        predict.predict_url("https://example.com")


def test_api_returns_unknown_when_model_file_missing(tmp_path, monkeypatch):
    missing = tmp_path / "does_not_exist.joblib"
    monkeypatch.setattr(predict, "MODEL_PATH", missing)

    response = client.post(
        "/api/v1/analyze",
        json={"url": "https://example.com/login", "client_version": "0.1.0"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "UNKNOWN"
    assert body["score"] is None
    assert body["model_version"] == "unavailable"
    assert body["reasons"] == []


# --------------------------------------------------
# Artifact Validation
# --------------------------------------------------

@pytest.mark.parametrize(
    "bad_artifact",
    [
        None,
        "not-a-dict",
        [],
        {},
        {"model": _DummyEstimator()},
        {"feature_names": list(FEATURE_NAMES)},
        {"model": _DummyEstimator(), "feature_names": "url_length"},
        {"model": _DummyEstimator(), "feature_names": list(FEATURE_NAMES[:-1])},
        {"model": _DummyEstimator(), "feature_names": list(reversed(FEATURE_NAMES))},
        {"model": _NoPredictEstimator(), "feature_names": list(FEATURE_NAMES)},
        {"model": _NonCallablePredictEstimator(), "feature_names": list(FEATURE_NAMES)},
        {"model": _NoProbaEstimator(), "feature_names": list(FEATURE_NAMES)},
        {"model": _NoClassesEstimator(), "feature_names": list(FEATURE_NAMES)},
        {"model": _DummyEstimator(classes=[0, 2]), "feature_names": list(FEATURE_NAMES)},
        {"model": _DummyEstimator(classes=[False, True]), "feature_names": list(FEATURE_NAMES)},
    ],
)
def test_invalid_artifact_fails_safely(tmp_path, monkeypatch, bad_artifact):
    fake_path = _fake_model_path(tmp_path)
    monkeypatch.setattr(predict, "MODEL_PATH", fake_path)

    with patch("backend.predict.joblib.load", return_value=bad_artifact):
        with pytest.raises(ValueError):
            predict.predict_url("https://example.com")

    # Invalid artifact must not be cached.
    assert predict._cached_artifact is None


def test_api_returns_unknown_for_invalid_artifact(tmp_path, monkeypatch):
    fake_path = _fake_model_path(tmp_path)
    monkeypatch.setattr(predict, "MODEL_PATH", fake_path)

    with patch("backend.predict.joblib.load", return_value={"model": _NoClassesEstimator(), "feature_names": list(FEATURE_NAMES)}):
        response = client.post(
            "/api/v1/analyze",
            json={"url": "https://example.com/login", "client_version": "0.1.0"},
        )

    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "UNKNOWN"
    assert body["score"] is None
    assert body["model_version"] == "unavailable"
    assert body["reasons"] == []


# --------------------------------------------------
# Prediction Output & Data Minimization
# --------------------------------------------------

def test_predict_url_phishing_omits_raw_url_and_preserves_fields(tmp_path, monkeypatch):
    fake_path = _fake_model_path(tmp_path)
    monkeypatch.setattr(predict, "MODEL_PATH", fake_path)

    artifact = _valid_artifact(prediction=1, probs=(0.17654, 0.82346), classes=(0, 1))
    with patch("backend.predict.joblib.load", return_value=artifact):
        result = predict.predict_url("https://example.com/secret?token=abc")

    assert "url" not in result
    assert "model_version" not in result
    assert result == {
        "prediction": 1,
        "result": "Phishing",
        "phishing_probability": 0.82346,
    }


def test_predict_url_legitimate_and_optional_model_version(tmp_path, monkeypatch):
    fake_path = _fake_model_path(tmp_path)
    monkeypatch.setattr(predict, "MODEL_PATH", fake_path)

    # Reversed class order verifies dynamic class 1 indexing works accurately.
    artifact = _valid_artifact(
        prediction=0,
        probs=(0.12344, 0.87656),
        classes=(1, 0),
        model_version="rf-candidate-v1",
    )
    with patch("backend.predict.joblib.load", return_value=artifact):
        result = predict.predict_url("https://example.com")

    assert "url" not in result
    assert result == {
        "prediction": 0,
        "result": "No threat detected",
        "phishing_probability": 0.12344,
        "model_version": "rf-candidate-v1",
    }


# --------------------------------------------------
# Model Version Validation & Artifact Metadata
# --------------------------------------------------

@pytest.mark.parametrize(
    "raw_version, expected",
    [
        ("rf-2026-12-28", "rf-2026-12-28"),
        ("  v1.0.0_rc1  ", "v1.0.0_rc1"),
    ],
)
def test_get_model_version_accepts_valid_env_value(monkeypatch, raw_version, expected):
    monkeypatch.setenv(train_model.MODEL_VERSION_ENV_VAR, raw_version)
    assert train_model.get_model_version() == expected


@pytest.mark.parametrize(
    "bad_version",
    [
        None,
        "",
        "   ",
        "bad version!",
        "v1/../../etc",
        "v" * 65,
    ],
)
def test_get_model_version_rejects_missing_or_invalid_env_value(monkeypatch, bad_version):
    if bad_version is None:
        monkeypatch.delenv(train_model.MODEL_VERSION_ENV_VAR, raising=False)
    else:
        monkeypatch.setenv(train_model.MODEL_VERSION_ENV_VAR, bad_version)

    with pytest.raises(ValueError):
        train_model.get_model_version()


@pytest.mark.parametrize(
    "invalid_version",
    ["", "   ", "bad version!", "v" * 65, 123, None],
)
def test_invalid_artifact_model_version_falls_back_to_unverified(
    tmp_path, monkeypatch, invalid_version
):
    fake_path = _fake_model_path(tmp_path)
    monkeypatch.setattr(predict, "MODEL_PATH", fake_path)

    artifact = _valid_artifact(prediction=0, probs=(0.9, 0.1), classes=(0, 1))
    artifact["model_version"] = invalid_version

    with patch("backend.predict.joblib.load", return_value=artifact):
        with patch(
            "backend.main.predict_url_with_timeout",
            side_effect=lambda url, **_: predict.predict_url(url),
        ):
            result = predict.predict_url("https://example.com")
            response = client.post(
                "/api/v1/analyze",
                json={"url": "https://example.com", "client_version": "0.1.0"},
            )

    assert "model_version" not in result
    assert response.status_code == 200
    assert response.json()["model_version"] == "unverified"


def test_legacy_artifact_without_model_version_returns_unverified_via_api(tmp_path, monkeypatch):
    fake_path = _fake_model_path(tmp_path)
    monkeypatch.setattr(predict, "MODEL_PATH", fake_path)

    artifact = _valid_artifact(prediction=0, probs=(0.9, 0.1), classes=(0, 1))
    assert "model_version" not in artifact

    with patch("backend.predict.joblib.load", return_value=artifact):
        with patch(
            "backend.main.predict_url_with_timeout",
            side_effect=lambda url, **_: predict.predict_url(url),
        ):
            result = predict.predict_url("https://example.com")
            response = client.post(
                "/api/v1/analyze",
                json={"url": "https://example.com", "client_version": "0.1.0"},
            )

    assert "model_version" not in result
    assert response.status_code == 200
    body = response.json()
    assert body["model_version"] == "unverified"
    assert body["verdict"] == "UNKNOWN"


def test_train_model_saves_configured_model_version_end_to_end(tmp_path, monkeypatch):
    dataset_file = tmp_path / "urls.csv"
    dataset_file.write_text(
        "\n".join(
            [
                "url,label",
                "https://example.com,0",
                "https://example.org/about,0",
                "https://docs.example.net,0",
                "https://www.example.edu,0",
                "https://blog.example.com/news,0",
                "http://192.168.1.1/login,1",
                "http://10.0.0.1/verify/account,1",
                "http://secure-login.example.test/password,1",
                "http://update-banking.example.test/confirm,1",
                "http://free-bonus.example.test/signin,1",
            ]
        ),
        encoding="utf-8",
    )
    model_file = tmp_path / "models" / "phishing_model.joblib"

    monkeypatch.setenv(train_model.MODEL_VERSION_ENV_VAR, "rf-test-v1.0")
    monkeypatch.setattr(train_model, "DATASET_PATH", dataset_file)
    monkeypatch.setattr(train_model, "MODEL_PATH", model_file)
    monkeypatch.setattr(predict, "MODEL_PATH", model_file)

    train_model.train_model()

    saved = joblib.load(model_file)
    assert set(saved.keys()) == {"model", "feature_names", "model_version"}
    assert saved["feature_names"] == FEATURE_NAMES
    assert saved["model_version"] == "rf-test-v1.0"

    result = predict.predict_url("https://example.com")
    assert result["model_version"] == "rf-test-v1.0"
    assert "url" not in result

    response = client.post(
        "/api/v1/analyze",
        json={"url": "https://example.com", "client_version": "0.1.0"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["model_version"] == "rf-test-v1.0"
    # Thresholds remain None (intentional) -> verdict stays fail-safe UNKNOWN.
    assert body["verdict"] == "UNKNOWN"


def test_train_model_fails_before_loading_dataset_when_version_missing(tmp_path, monkeypatch):
    monkeypatch.delenv(train_model.MODEL_VERSION_ENV_VAR, raising=False)
    monkeypatch.setattr(train_model, "DATASET_PATH", tmp_path / "missing.csv")

    with pytest.raises(ValueError, match="THREATLENS_MODEL_VERSION"):
        train_model.train_model()
