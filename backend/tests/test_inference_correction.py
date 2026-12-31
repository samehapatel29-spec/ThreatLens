import pytest

from backend import predict
from backend.predict import predict_url


VERIFIED_APEX_URLS = [
    "https://paytm.com",
    "https://www.paytm.com",
    "https://hdfcbank.com",
    "https://www.hdfcbank.com",
    "https://sbi.co.in",
    "https://npci.org.in",
    "https://mygov.in",
]

DECEPTIVE_URLS = [
    "https://paytm.com.evil.com",
    "https://paytm.com@evil.com",
    "https://paytm.com-secure.net",
    "https://paytms.com",
    "https://login.paytm.com",
    "https://www.login.paytm.com",
    "https://secure.paytm.com.evil.com",
]


# --- Verified domains -------------------------------------------------------

@pytest.mark.parametrize("url", VERIFIED_APEX_URLS)
def test_verified_domains_are_not_threat(url):
    output = predict_url(url)
    assert output["verdict"] == "NO_THREAT_DETECTED"
    assert output["result"] == "No threat detected"
    assert any(
        reason["code"] == "ALLOWLISTED_VERIFIED_DOMAIN"
        for reason in output["reasons"]
    )


@pytest.mark.parametrize(
    "host",
    ["paytm.com", "www.paytm.com", "paytm.com.", "hdfcbank.com"],
)
def test_allowlist_accepts_exact_apex_and_www(host):
    assert predict._is_verified_allowlisted(host) is True


# --- Deceptive domains ------------------------------------------------------

@pytest.mark.parametrize("url", DECEPTIVE_URLS)
def test_deceptive_domains_are_not_allowlisted(url):
    host = predict._extract_host(url)
    assert predict._is_verified_allowlisted(host) is False


@pytest.mark.parametrize("host", ["google.com", "paytms.com", "192.168.0.1"])
def test_non_verified_hosts_are_not_allowlisted(host):
    assert predict._is_verified_allowlisted(host) is False


# --- Apex ambiguity guard ---------------------------------------------------

def test_apex_ambiguity_returns_unknown():
    # nipgl.com shares an identical feature vector with paytm.com (documented
    # apex collision) and carries no corroborating signals.
    output = predict_url("https://nipgl.com")
    assert output["verdict"] == "UNKNOWN"
    assert any(
        reason["code"] == "APEX_AMBIGUOUS" for reason in output["reasons"]
    )


def test_apex_guard_downgrades_uncorroborated_apex():
    verdict, cause = predict._apply_apex_guard(
        "nipgl.com",
        {"subdomain_count": 0, "at_symbol": 0, "ip_address": 0,
         "suspicious_keyword_count": 0},
        predict.VERDICT_DANGEROUS,
    )
    assert verdict == "UNKNOWN"
    assert cause == "APEX_AMBIGUOUS"


def test_apex_guard_keeps_corroborated_apex():
    verdict, cause = predict._apply_apex_guard(
        "secure-login-paytm.xyz",
        {"subdomain_count": 0, "at_symbol": 0, "ip_address": 0,
         "suspicious_keyword_count": 3},
        predict.VERDICT_DANGEROUS,
    )
    assert verdict == predict.VERDICT_DANGEROUS
    assert cause is None


# --- Verdict thresholds (all four verdicts) ---------------------------------

def test_threshold_mapping_covers_all_verdicts():
    assert predict._classify(0.05) == predict.VERDICT_NO_THREAT
    assert predict._classify(0.50) == predict.VERDICT_SUSPICIOUS
    assert predict._classify(0.95) == predict.VERDICT_DANGEROUS


def test_dangerous_verdict_carries_reasons():
    output = predict_url("http://secure-login-verify-paytm.xyz")
    assert output["verdict"] == predict.VERDICT_DANGEROUS
    assert len(output["reasons"]) >= 1


# --- Invalid input ----------------------------------------------------------

@pytest.mark.parametrize("url", ["", "   "])
def test_invalid_url_raises_value_error(url):
    with pytest.raises(ValueError):
        predict_url(url)


# --- Model failure ----------------------------------------------------------

def test_model_failure_returns_unknown(monkeypatch):
    monkeypatch.setattr(
        predict, "MODEL_PATH", predict.Path("models/does_not_exist.joblib")
    )
    monkeypatch.setattr(predict, "_MODEL", None)
    monkeypatch.setattr(predict, "_FEATURE_NAMES", None)
    monkeypatch.setattr(predict, "_MODEL_VERSION", None)

    output = predict_url("https://example.org")

    assert output["verdict"] == "UNKNOWN"
    assert output["score"] is None
    assert output["model_version"] == predict.DEFAULT_MODEL_VERSION
    assert any(
        reason["code"] == "MODEL_UNAVAILABLE" for reason in output["reasons"]
    )


def test_allowlisted_domain_returns_unknown_on_model_failure(monkeypatch):
    # Fail-safe: a service failure must win over the allowlist, so a verified
    # domain is never reported as safe while the model is unavailable.
    monkeypatch.setattr(
        predict, "MODEL_PATH", predict.Path("models/does_not_exist.joblib")
    )
    monkeypatch.setattr(predict, "_MODEL", None)
    monkeypatch.setattr(predict, "_FEATURE_NAMES", None)
    monkeypatch.setattr(predict, "_MODEL_VERSION", None)

    output = predict_url("https://paytm.com")

    assert output["verdict"] == "UNKNOWN"
    assert output["score"] is None
    assert any(
        reason["code"] == "MODEL_UNAVAILABLE" for reason in output["reasons"]
    )
