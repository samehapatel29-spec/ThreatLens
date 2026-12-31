from backend.reason_mapping import generate_reasons


def test_ip_host_reason():
    reasons = generate_reasons({"ip_address": 1})
    assert [r["code"] for r in reasons] == ["IP_HOST"]


def test_no_https_sensitive_reason():
    reasons = generate_reasons(
        {"https": 0}, "http://example.com/login"
    )
    assert [r["code"] for r in reasons] == ["NO_HTTPS_SENSITIVE"]


def test_http_normal_page_no_warning():
    reasons = generate_reasons(
        {"https": 0}, "http://example.com/about"
    )
    assert reasons == []


def test_https_login_no_http_warning():
    reasons = generate_reasons(
        {"https": 1}, "https://example.com/login"
    )
    assert reasons == []


def test_http_payment_warning():
    reasons = generate_reasons(
        {"https": 0}, "http://example.com/payment"
    )
    assert [r["code"] for r in reasons] == ["NO_HTTPS_SENSITIVE"]


def test_at_symbol_not_emitted():
    reasons = generate_reasons({"at_symbol": 1})
    assert reasons == []


def test_suspicious_keywords_not_emitted():
    reasons = generate_reasons({"suspicious_keyword_count": 3})
    assert reasons == []


def test_combined_supported_reasons():
    features = {
        "ip_address": 1,
        "https": 0,
        "at_symbol": 1,
        "suspicious_keyword_count": 2,
    }

    reasons = generate_reasons(
        features, "http://example.com/login"
    )

    assert [r["code"] for r in reasons] == [
        "IP_HOST",
        "NO_HTTPS_SENSITIVE",
    ]


def test_clean_features():
    assert generate_reasons({}) == []


def test_missing_values():
    features = {
        "ip_address": None,
        "https": None,
        "at_symbol": None,
        "suspicious_keyword_count": None,
    }
    assert generate_reasons(features) == []


def test_zero_values():
    features = {
        "ip_address": 0,
        "https": 1,
        "at_symbol": 0,
        "suspicious_keyword_count": 0,
    }
    assert generate_reasons(features) == []


def test_negative_keyword_count():
    assert generate_reasons({"suspicious_keyword_count": -1}) == []


def test_unexpected_string_values():
    features = {
        "ip_address": "yes",
        "https": "false",
        "at_symbol": "yes",
        "suspicious_keyword_count": "high",
    }
    assert generate_reasons(features) == []


def test_invalid_features_type():
    assert generate_reasons(None) == []
    assert generate_reasons(["ip_address"]) == []


def test_http_without_url_no_warning():
    assert generate_reasons({"https": 0}) == []
    assert generate_reasons({"https": 0}, "") == []
    assert generate_reasons({"https": 0}, None) == []


def test_http_sensitive_keyword_outside_path_no_warning():
    assert generate_reasons({"https": 0}, "http://login.example.com/about") == []
    assert generate_reasons({"https": 0}, "http://example.com/about?next=login") == []


def test_http_sensitive_path_without_scheme():
    reasons = generate_reasons({"https": 0}, "example.com/login")
    assert [r["code"] for r in reasons] == ["NO_HTTPS_SENSITIVE"]


def test_boolean_keyword_count_ignored():
    assert generate_reasons({"suspicious_keyword_count": True}) == []


def test_predict_url_integration_fields():
    from backend.predict import predict_url

    output = predict_url("https://www.google.com")
    assert {
        "url",
        "prediction",
        "result",
        "phishing_probability",
        "reasons",
        "verdict",
        "score",
        "model_version",
    }.issubset(set(output.keys()))
    assert isinstance(output["prediction"], int)
    assert output["result"] in {"Phishing", "No threat detected"}
    assert isinstance(output["phishing_probability"], float)
    assert isinstance(output["reasons"], list)