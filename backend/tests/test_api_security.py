import socket
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend import predict
from backend.main import app


FROZEN_VERDICTS = {
    "NO_THREAT_DETECTED",
    "SUSPICIOUS",
    "DANGEROUS",
    "UNKNOWN",
}


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


# --- Runtime assets are independent of the process working directory ---------

def test_runtime_assets_are_absolute_and_exist():
    for path in (
        predict.MODEL_PATH,
        predict.VERIFIED_DOMAINS_PATH,
        predict._PSL_PATH,
    ):
        assert path.is_absolute()
        assert path.exists()


def test_runtime_assets_resolve_from_repo_root_not_cwd(tmp_path, monkeypatch):
    repo_root = Path(predict.__file__).resolve().parent.parent

    monkeypatch.chdir(tmp_path)

    assert predict.MODEL_PATH == repo_root / "models" / "phishing_model.joblib"
    assert predict.MODEL_PATH.exists()
    assert predict._PSL_PATH.exists()


# --- SSRF: the submitted URL is never fetched server-side -------------------

def test_predict_url_never_uses_network(monkeypatch):
    def _forbidden(*args, **kwargs):
        raise AssertionError("network access attempted during prediction")

    monkeypatch.setattr(socket, "socket", _forbidden)
    monkeypatch.setattr(socket, "create_connection", _forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", _forbidden)

    # Covers the model path plus registrable-domain (Public Suffix List) lookups.
    for url in (
        "https://www.google.com",
        "https://a.b.example.co.uk",
        "http://192.168.0.1/login",
    ):
        assert predict.predict_url(url)["verdict"] in FROZEN_VERDICTS


# --- Input validation at the HTTP boundary ----------------------------------

def test_empty_url_rejected(client):
    assert client.post("/api/v1/analyze", json={"url": ""}).status_code == 422


def test_whitespace_url_rejected(client):
    # Whitespace-only input is now rejected by the schema validator (422),
    # not by the inference layer (previously 400).
    assert client.post("/api/v1/analyze", json={"url": "   "}).status_code == 422


def test_missing_field_rejected(client):
    assert client.post("/api/v1/analyze", json={}).status_code == 422


def _url_of_length(total_length: int) -> str:
    # A valid host ("example.com") padded with a long path so the URL is
    # exactly `total_length` chars: 8 (https://) + 11 (host) + 1 (/) + padding.
    prefix = "https://example.com/"
    return prefix + "a" * (total_length - len(prefix))


def test_url_at_max_length_is_accepted(client):
    url = _url_of_length(2048)
    assert len(url) == 2048
    response = client.post("/api/v1/analyze", json={"url": url})
    assert response.status_code == 200


def test_oversized_url_is_rejected(client):
    url = _url_of_length(2049)
    assert len(url) == 2049
    response = client.post("/api/v1/analyze", json={"url": url})
    assert response.status_code == 422


# --- Strict URL validation rules --------------------------------------------

ENDPOINTS = ["/api/v1/analyze", "/analyze"]

# (id, url) pairs that must be rejected at the schema boundary.
INVALID_URLS = [
    ("ftp-scheme", "ftp://example.com"),
    ("javascript-scheme", "javascript:alert(1)"),
    ("file-scheme", "file:///etc/passwd"),
    ("no-scheme", "example.com"),
    ("missing-host", "https://"),
    ("credentials", "https://user:pw@example.com"),
    ("username-only", "https://user@example.com"),
    ("password-only", "https://:pw@example.com"),
    ("invalid-port", "https://example.com:abc"),
    ("port-out-of-range", "https://example.com:99999"),
    ("leading-whitespace", "  https://example.com"),
    ("trailing-whitespace", "https://example.com  "),
    ("whitespace-only", "   "),
]


def test_javascript_scheme_rejected(client):
    # Formerly the "malformed scheme" fail-safe case. With strict validation it
    # is rejected before reaching the inference layer.
    response = client.post("/api/v1/analyze", json={"url": "javascript:alert(1)"})
    assert response.status_code == 422


def test_ftp_scheme_rejected(client):
    response = client.post("/api/v1/analyze", json={"url": "ftp://example.com"})
    assert response.status_code == 422


def test_missing_hostname_rejected(client):
    response = client.post("/api/v1/analyze", json={"url": "https://"})
    assert response.status_code == 422


@pytest.mark.parametrize(
    "url",
    [
        "https://user:pw@example.com",
        "https://user@example.com",
        "https://:pw@example.com",
    ],
)
def test_embedded_credentials_rejected(client, url):
    assert client.post("/api/v1/analyze", json={"url": url}).status_code == 422


@pytest.mark.parametrize(
    "url",
    ["https://example.com:abc", "https://example.com:99999"],
)
def test_invalid_port_rejected(client, url):
    assert client.post("/api/v1/analyze", json={"url": url}).status_code == 422


@pytest.mark.parametrize(
    "url",
    ["  https://example.com", "https://example.com  ", "\thttps://example.com"],
)
def test_leading_or_trailing_whitespace_rejected(client, url):
    assert client.post("/api/v1/analyze", json={"url": url}).status_code == 422


@pytest.mark.parametrize("endpoint", ENDPOINTS)
@pytest.mark.parametrize(
    "url",
    [url for _, url in INVALID_URLS],
    ids=[case_id for case_id, _ in INVALID_URLS],
)
def test_invalid_urls_rejected_on_both_endpoints(client, endpoint, url):
    response = client.post(endpoint, json={"url": url})
    assert response.status_code == 422, f"accepted on {endpoint}: {url!r}"


@pytest.mark.parametrize("endpoint", ENDPOINTS)
@pytest.mark.parametrize("url", ["https://example.com", "http://192.168.0.1/login"])
def test_valid_urls_pass_validation_on_both_endpoints(client, endpoint, url):
    # Legacy /analyze may answer 503 for an unverifiable apex, but a valid URL
    # must never be rejected by the request validator.
    assert client.post(endpoint, json={"url": url}).status_code != 422


# --- Response schema: frozen verdict enum and field set ---------------------

def test_v1_verdict_is_within_frozen_enum(client):
    for url in (
        "https://www.google.com",
        "https://nipgl.com",
        "http://192.168.0.1/login",
    ):
        body = client.post("/api/v1/analyze", json={"url": url}).json()
        assert body["verdict"] in FROZEN_VERDICTS
        assert set(body) == {
            "request_id",
            "verdict",
            "score",
            "model_version",
            "reasons",
        }


def test_v1_openapi_documents_verdict_enum(client):
    schema = client.get("/openapi.json").json()
    verdict = schema["components"]["schemas"]["AnalyzeResponse"]["properties"]["verdict"]
    assert sorted(verdict.get("enum", [])) == sorted(FROZEN_VERDICTS)


# --- Data minimisation: the raw URL is never echoed back --------------------

def test_v1_response_does_not_echo_raw_url(client):
    # Must be a URL that passes strict validation (no embedded credentials).
    response = client.post(
        "/api/v1/analyze",
        json={"url": "https://secure-login-verify-paytm.xyz/login?token=abc"},
    )
    assert response.status_code == 200
    assert "url" not in response.json()
    assert "token=abc" not in response.text


def test_legacy_response_does_not_echo_raw_url(client):
    # Must be a URL that passes strict validation (no embedded credentials).
    response = client.post(
        "/analyze",
        json={"url": "https://secure-login-verify-paytm.xyz/login?token=abc123"},
    )
    assert response.status_code == 200
    assert "url" not in response.json()
    assert "token=abc123" not in response.text


# --- Fail-safe UNKNOWN at the HTTP boundary ---------------------------------

def _break_model(monkeypatch):
    monkeypatch.setattr(predict, "_MODEL", None)
    monkeypatch.setattr(predict, "_FEATURE_NAMES", None)
    monkeypatch.setattr(predict, "_MODEL_VERSION", None)
    monkeypatch.setattr(predict, "MODEL_PATH", Path("models/does_not_exist.joblib"))


def test_v1_returns_unknown_when_model_unavailable(client, monkeypatch):
    _break_model(monkeypatch)

    body = client.post("/api/v1/analyze", json={"url": "https://www.google.com"}).json()

    assert body["verdict"] == "UNKNOWN"
    assert body["score"] is None


def test_legacy_returns_503_when_model_unavailable(client, monkeypatch):
    _break_model(monkeypatch)

    response = client.post("/analyze", json={"url": "https://www.google.com"})

    assert response.status_code == 503
