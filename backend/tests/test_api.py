import logging
import math
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from backend import main
from backend.feature_extraction import extract_features
from backend.reason_mapping import generate_reasons


client = TestClient(main.app)


def _payload(url="https://example.com/login", client_version="0.1.0"):
    return {"url": url, "client_version": client_version}


# --------------------------------------------------
# Health Checks & Security Headers
# --------------------------------------------------

def test_root_health():
    response = client.get("/")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "active"
    assert body["version"] == main.API_VERSION
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["cache-control"] == "no-store"


def test_health_endpoint():
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["version"] == main.API_VERSION


# --------------------------------------------------
# Valid URL Handling & Fail-Safe Verdict Mapping
# --------------------------------------------------

def test_valid_https_url_returns_unknown_without_verified_thresholds():
    mock_result = {
        "prediction": 1,
        "phishing_probability": 0.82,
        "model_version": "rf-2026-12-01",
    }
    with patch("backend.main.predict_url", return_value=mock_result):
        response = client.post("/api/v1/analyze", json=_payload("https://example.com/login"))

    assert response.status_code == 200
    body = response.json()
    assert body["request_id"]
    # Without verified ML thresholds, positive predictions must NOT jump straight to DANGEROUS.
    assert body["verdict"] == "UNKNOWN"
    assert body["score"] == 0.82
    assert body["model_version"] == "rf-2026-12-01"
    assert body["reasons"] == []


def test_valid_http_url():
    mock_result = {"prediction": 0, "phishing_probability": 0.12}
    with patch("backend.main.predict_url", return_value=mock_result):
        response = client.post("/api/v1/analyze", json=_payload("http://example.com/page"))

    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "UNKNOWN"
    assert body["score"] == 0.12
    assert body["model_version"] == "unverified"
    assert body["reasons"] == []


def test_valid_url_with_port_and_query():
    mock_result = {"prediction": 0, "phishing_probability": 0.05}
    with patch("backend.main.predict_url", return_value=mock_result):
        response = client.post(
            "/api/v1/analyze",
            json=_payload("https://example.com:8443/path/to/login?ref=abc"),
        )
    assert response.status_code == 200
    assert response.json()["verdict"] == "UNKNOWN"


def test_ip_host_emits_supported_reason():
    mock_result = {"prediction": 1, "phishing_probability": 0.91}
    with patch("backend.main.predict_url", return_value=mock_result):
        response = client.post("/api/v1/analyze", json=_payload("http://192.168.1.1/login"))

    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "UNKNOWN"
    assert body["reasons"] == [
        {
            "code": "IP_HOST",
            "label": "IP address used as hostname",
        },
        {
            "code": "NO_HTTPS",
            "label": "Connection does not use HTTPS",
        },
    ]


def test_ip_host_non_sensitive_http_emits_only_ip_host():
    mock_result = {"prediction": 0, "phishing_probability": 0.25}
    with patch("backend.main.predict_url", return_value=mock_result):
        response = client.post("/api/v1/analyze", json=_payload("http://192.168.1.1/status"))

    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "UNKNOWN"
    assert body["reasons"] == [
        {
            "code": "IP_HOST",
            "label": "IP address used as hostname",
        }
    ]


def test_sensitive_http_url_produces_no_https_reason():
    mock_result = {"prediction": 1, "phishing_probability": 0.85}
    with patch("backend.main.predict_url", return_value=mock_result):
        response = client.post("/api/v1/analyze", json=_payload("http://example.com/login"))

    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "UNKNOWN"
    assert body["reasons"] == [
        {
            "code": "NO_HTTPS",
            "label": "Connection does not use HTTPS",
        }
    ]


def test_sensitive_https_url_does_not_produce_no_https_reason():
    mock_result = {"prediction": 0, "phishing_probability": 0.15}
    with patch("backend.main.predict_url", return_value=mock_result):
        response = client.post("/api/v1/analyze", json=_payload("https://example.com/checkout"))

    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "UNKNOWN"
    assert body["reasons"] == []


def test_normal_http_url_does_not_produce_no_https_reason():
    mock_result = {"prediction": 0, "phishing_probability": 0.1}
    with patch("backend.main.predict_url", return_value=mock_result):
        response = client.post("/api/v1/analyze", json=_payload("http://example.com/about"))

    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "UNKNOWN"
    assert body["reasons"] == []


def test_reasons_are_deduplicated_and_unsupported_codes_dropped():
    mock_result = {"prediction": 1, "phishing_probability": 0.9}
    fake_mapper_output = [
        {"code": "IP_HOST", "label": "mapper ip label"},
        {"code": "NO_HTTPS_SENSITIVE", "label": "mapper sensitive http label"},
        {"code": "NO_HTTPS", "label": "duplicate no https"},
        {"code": "TYPOSQUATTING_BRAND", "label": "unsupported"},
        {"code": "RECENT_DOMAIN_AGE", "label": "unsupported"},
        {"code": "UNKNOWN_CUSTOM_CODE", "label": "unsupported"},
        "invalid-entry",
        {"label": "missing-code"},
    ]
    with patch("backend.main.predict_url", return_value=mock_result):
        with patch("backend.main.generate_reasons", return_value=fake_mapper_output):
            response = client.post("/api/v1/analyze", json=_payload("http://192.168.1.1/login"))

    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "UNKNOWN"
    assert body["reasons"] == [
        {
            "code": "IP_HOST",
            "label": "IP address used as hostname",
        },
        {
            "code": "NO_HTTPS",
            "label": "Connection does not use HTTPS",
        },
    ]


def test_reason_mapping_at_symbol_feature():
    triggered = generate_reasons({"at_symbol": 1})
    assert triggered == [
        {"code": "AT_SYMBOL", "label": main.REASON_LABELS["AT_SYMBOL"]}
    ]

    assert generate_reasons({"at_symbol": 0}) == []
    assert generate_reasons({"at_symbol": True}) == []


def test_api_at_symbol_in_query_emits_supported_reason():
    mock_result = {"prediction": 0, "phishing_probability": 0.2}
    with patch("backend.main.predict_url", return_value=mock_result):
        response = client.post(
            "/api/v1/analyze",
            json=_payload("https://example.com/profile?email=user@example.com"),
        )

    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "UNKNOWN"
    assert body["reasons"] == [
        {
            "code": "AT_SYMBOL",
            "label": "URL contains an @ symbol",
        }
    ]


@pytest.mark.parametrize("count", [2, 3, 5])
def test_reason_mapping_suspicious_keywords_triggered(count):
    reasons = generate_reasons({"suspicious_keyword_count": count})
    assert reasons == [
        {"code": "SUSPICIOUS_KEYWORDS", "label": main.REASON_LABELS["SUSPICIOUS_KEYWORDS"]}
    ]


@pytest.mark.parametrize("count", [0, 1, None, True])
def test_reason_mapping_suspicious_keywords_not_triggered(count):
    assert generate_reasons({"suspicious_keyword_count": count}) == []


def test_api_multiple_reasons_returned_together():
    mock_result = {"prediction": 1, "phishing_probability": 0.88}
    with patch("backend.main.predict_url", return_value=mock_result):
        response = client.post(
            "/api/v1/analyze",
            json=_payload("http://192.168.1.1/login/verify?user=a@b"),
        )

    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "UNKNOWN"
    assert body["reasons"] == [
        {"code": "IP_HOST", "label": "IP address used as hostname"},
        {"code": "NO_HTTPS", "label": "Connection does not use HTTPS"},
        {"code": "AT_SYMBOL", "label": "URL contains an @ symbol"},
        {"code": "SUSPICIOUS_KEYWORDS", "label": "URL contains suspicious keywords"},
    ]


@pytest.mark.parametrize(
    ("code", "expected_label"),
    [
        ("IP_HOST", "IP address used as hostname"),
        ("NO_HTTPS", "Connection does not use HTTPS"),
        ("AT_SYMBOL", "URL contains an @ symbol"),
        ("SUSPICIOUS_KEYWORDS", "URL contains suspicious keywords"),
    ],
)
def test_valid_reason_codes_and_labels(code, expected_label):
    assert main.REASON_LABELS[code] == expected_label
    reason = main.Reason(code=code, label=main.REASON_LABELS[code])
    assert reason.code == code
    assert reason.label == expected_label

    response = main.AnalysisResponse(
        request_id="req-reason-test",
        verdict="UNKNOWN",
        score=0.5,
        model_version="unverified",
        reasons=[reason],
    )
    assert response.reasons == [reason]


@pytest.mark.parametrize(
    "legacy_code",
    [
        "TYPOSQUATTING_BRAND",
        "RECENT_DOMAIN_AGE",
        "NO_HTTPS_SENSITIVE",
        "UNKNOWN_REASON",
    ],
)
def test_outdated_reason_codes_rejected(legacy_code):
    assert legacy_code not in main.REASON_LABELS
    with pytest.raises(ValidationError):
        main.Reason(code=legacy_code, label="Unsupported reason")


def test_ipv6_host_emits_ip_host_reason():
    mock_result = {"prediction": 0, "phishing_probability": 0.2}
    with patch("backend.main.predict_url", return_value=mock_result):
        response = client.post("/api/v1/analyze", json=_payload("https://[2001:db8::1]:8080/"))

    assert response.status_code == 200
    assert [r["code"] for r in response.json()["reasons"]] == ["IP_HOST"]


def test_verdict_mapping_with_configured_thresholds(monkeypatch):
    monkeypatch.setattr(main, "VERIFIED_LOW_RISK_THRESHOLD", 0.3)
    monkeypatch.setattr(main, "VERIFIED_HIGH_RISK_THRESHOLD", 0.8)

    assert main._map_verdict(0, 0.1) == "NO_THREAT_DETECTED"
    assert main._map_verdict(1, 0.9) == "DANGEROUS"
    assert main._map_verdict(0, 0.5) == "SUSPICIOUS"
    assert main._map_verdict(1, 0.5) == "SUSPICIOUS"
    # Conflicting evidence (prediction disagrees with threshold) -> SUSPICIOUS
    assert main._map_verdict(0, 0.9) == "SUSPICIOUS"
    assert main._map_verdict(1, 0.1) == "SUSPICIOUS"


def test_verdict_mapping_boundary_and_invalid_thresholds(monkeypatch):
    monkeypatch.setattr(main, "VERIFIED_LOW_RISK_THRESHOLD", 0.3)
    monkeypatch.setattr(main, "VERIFIED_HIGH_RISK_THRESHOLD", 0.8)

    # Exact boundaries
    assert main._map_verdict(0, 0.3) == "NO_THREAT_DETECTED"
    assert main._map_verdict(0, 0.3001) == "SUSPICIOUS"
    assert main._map_verdict(1, 0.8) == "DANGEROUS"
    assert main._map_verdict(1, 0.7999) == "SUSPICIOUS"
    assert main._map_verdict(0, 0.8) == "SUSPICIOUS"
    assert main._map_verdict(1, 0.3) == "SUSPICIOUS"

    # Unset or invalid threshold pairs must fail safe to UNKNOWN
    for low, high in [(None, 0.8), (0.3, None), (0.8, 0.3), (0.5, 0.5), (-0.1, 0.8), (0.3, 1.1)]:
        monkeypatch.setattr(main, "VERIFIED_LOW_RISK_THRESHOLD", low)
        monkeypatch.setattr(main, "VERIFIED_HIGH_RISK_THRESHOLD", high)
        assert main._map_verdict(0, 0.1) == "UNKNOWN"
        assert main._map_verdict(1, 0.9) == "UNKNOWN"


def test_max_length_url_allowed():
    base = "https://example.com/"
    exact_2048 = base + "a" * (2048 - len(base))
    assert len(exact_2048) == 2048
    mock_result = {"prediction": 0, "phishing_probability": 0.1}
    with patch("backend.main.predict_url", return_value=mock_result):
        response = client.post("/api/v1/analyze", json=_payload(exact_2048))
    assert response.status_code == 200


# --------------------------------------------------
# Strict URL Validation (4xx Responses)
# --------------------------------------------------

@pytest.mark.parametrize(
    "bad_url",
    [
        "ftp://example.com/file",
        "javascript:alert(1)",
        "data:text/html,hello",
        "file:///etc/passwd",
        "example.com/login",
        "www.example.com",
        "http:example.com",
        "https:example.com",
    ],
)
def test_invalid_scheme_rejected(bad_url):
    response = client.post("/api/v1/analyze", json=_payload(bad_url))
    assert response.status_code == 400
    assert bad_url not in response.json()["detail"]


def test_missing_url_rejected():
    response = client.post("/api/v1/analyze", json={"client_version": "0.1.0"})
    assert response.status_code == 422


def test_empty_url_rejected():
    response = client.post("/api/v1/analyze", json=_payload(""))
    assert response.status_code == 422


def test_whitespace_only_url_rejected():
    response = client.post("/api/v1/analyze", json=_payload("   "))
    assert response.status_code == 400


def test_url_exceeding_2048_chars_rejected():
    too_long = "https://example.com/" + "a" * 2048
    assert len(too_long) > 2048
    response = client.post("/api/v1/analyze", json=_payload(too_long))
    assert response.status_code == 422


@pytest.mark.parametrize(
    "credential_url",
    [
        "https://user:pass@example.com/login",
        "https://user@example.com/login",
        "https://@example.com/login",
        "https://:@example.com/login",
    ],
)
def test_url_with_credentials_rejected(credential_url):
    response = client.post("/api/v1/analyze", json=_payload(credential_url))
    assert response.status_code == 400
    assert "user" not in response.text.lower() or "user information" in response.text.lower()
    assert "pass" not in response.text.lower()


@pytest.mark.parametrize(
    "port_url",
    [
        "https://example.com:0/login",
        "https://example.com:65536/login",
        "https://example.com:99999/login",
        "https://example.com:abc/login",
        "https://example.com:/login",
        "https://example.com:80:90/login",
        "https://[::1]:/login",
        "https://[::1]:70000/login",
    ],
)
def test_invalid_port_rejected(port_url):
    response = client.post("/api/v1/analyze", json=_payload(port_url))
    assert response.status_code == 400


@pytest.mark.parametrize(
    "bad_url",
    [
        " https://example.com",
        "https://example.com ",
        "https://example.com/a b",
        "https://example.com/\tlogin",
        "https://example.com/\nlogin",
        "https://example.com/\rlogin",
        "https://example.com/\x00login",
        "https://",
        "https:///login",
        "https://example..com/login",
        "https://.example.com/login",
        "https://-example.com/login",
        "https://example.com\\@evil.com",
        "https://[invalid-ipv6/login",
    ],
)
def test_malformed_or_whitespace_url_rejected(bad_url):
    response = client.post("/api/v1/analyze", json=_payload(bad_url))
    assert response.status_code == 400


@pytest.mark.parametrize("bad_version", ["", "   ", "0.1 0", "v" * 31])
def test_invalid_client_version_rejected(bad_version):
    response = client.post("/api/v1/analyze", json=_payload(client_version=bad_version))
    assert response.status_code == 422


# --------------------------------------------------
# Inference Failures -> Fail-Safe UNKNOWN (NOT 400)
# --------------------------------------------------

def test_missing_model_returns_unknown():
    with patch("backend.main.predict_url", side_effect=FileNotFoundError("secret/path/model.joblib")):
        response = client.post("/api/v1/analyze", json=_payload("https://example.com/login"))

    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "UNKNOWN"
    assert body["score"] is None
    assert body["model_version"] == "unavailable"
    assert body["reasons"] == []
    assert "secret/path" not in response.text


def test_prediction_exception_returns_unknown():
    with patch("backend.main.predict_url", side_effect=RuntimeError("internal boom secret")):
        response = client.post("/api/v1/analyze", json=_payload("https://example.com/login"))

    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "UNKNOWN"
    assert body["score"] is None
    assert body["model_version"] == "unavailable"
    assert body["reasons"] == []
    assert "internal boom" not in response.text


def test_prediction_timeout_returns_unknown():
    with patch("backend.main.predict_url", side_effect=TimeoutError("inference timed out")):
        response = client.post("/api/v1/analyze", json=_payload("https://example.com/login"))

    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "UNKNOWN"
    assert body["score"] is None
    assert body["model_version"] == "unavailable"
    assert body["reasons"] == []


def test_prediction_server_error_returns_unknown():
    with patch("backend.main.predict_url", side_effect=ConnectionError("inference server error")):
        response = client.post("/api/v1/analyze", json=_payload("https://example.com/login"))

    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "UNKNOWN"
    assert body["score"] is None
    assert body["model_version"] == "unavailable"
    assert body["reasons"] == []


def test_feature_extraction_value_error_returns_unknown_not_400():
    def fake_predict(url):
        # Simulate extract_features raising ValueError during inference.
        extract_features("")

    with patch("backend.main.predict_url", side_effect=fake_predict):
        response = client.post("/api/v1/analyze", json=_payload("https://example.com/login"))

    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "UNKNOWN"
    assert body["score"] is None
    assert body["model_version"] == "unavailable"
    assert body["reasons"] == []


@pytest.mark.parametrize(
    "bad_output",
    [
        None,
        "phishing",
        {},
        {"prediction": 1},
        {"phishing_probability": 0.5},
        {"prediction": 2, "phishing_probability": 0.5},
        {"prediction": -1, "phishing_probability": 0.5},
        {"prediction": True, "phishing_probability": 0.5},
        {"prediction": 1.5, "phishing_probability": 0.5},
        {"prediction": "1", "phishing_probability": 0.5},
        {"prediction": 1, "phishing_probability": 1.5},
        {"prediction": 1, "phishing_probability": -0.1},
        {"prediction": 1, "phishing_probability": math.nan},
        {"prediction": 1, "phishing_probability": math.inf},
        {"prediction": 1, "phishing_probability": True},
        {"prediction": 1, "phishing_probability": "0.8"},
    ],
)
def test_invalid_prediction_output_returns_unknown_not_400(bad_output):
    with patch("backend.main.predict_url", return_value=bad_output):
        response = client.post("/api/v1/analyze", json=_payload("https://example.com/login"))

    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "UNKNOWN"
    assert body["score"] is None
    assert body["model_version"] == "unavailable"
    assert body["reasons"] == []


def test_raw_url_not_logged_or_returned(caplog):
    submitted_url = "https://sensitive-example.test/reset?token=secret-token-123"
    with caplog.at_level(logging.DEBUG, logger="threatlens.api"):
        with patch("backend.main.predict_url", side_effect=RuntimeError(f"failed on {submitted_url}")):
            response = client.post("/api/v1/analyze", json=_payload(submitted_url))

    assert response.status_code == 200
    assert response.json()["verdict"] == "UNKNOWN"
    assert "secret-token-123" not in response.text
    assert "sensitive-example.test" not in response.text
    assert "secret-token-123" not in caplog.text
    assert "sensitive-example.test" not in caplog.text


def test_validate_url_does_not_prepend_scheme():
    with pytest.raises(main.URLValidationError):
        main.validate_url("example.com/login")
