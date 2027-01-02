"""Focused tests for the strict URL validation contract (B-03).

Only http/https URLs with a well-formed hostname and no embedded userinfo are
accepted. Validation is purely lexical: the submitted URL is never fetched and
is never echoed in error messages, so credentials cannot leak.

This suite exercises the single shared validator
(`backend.predict.validate_url`) that is reused by both the API boundary
(`backend/main.py`) and the inference layer.
"""

import pytest

from backend import predict
from backend.predict import predict_url


VALID_URLS = [
    "http://example.com",
    "https://example.com",
    "https://www.example.com",
    "http://sub.example.co.in/path?q=1",
    "https://example.com:8443/path",
    "http://example.com:80",
    "https://example.com:65535",
]

VALID_PORT_URLS = [
    "http://example.com:80",
    "https://example.com:443",
    "https://example.com:8443/path",
    "https://example.com:65535",
]

INVALID_PORT_URLS = [
    "http://example.com:99999",
    "http://example.com:abc",
    "http://example.com:0",
    "http://example.com:",
    "https://example.com:-1",
]

HYPHEN_LABEL_URLS = [
    "http://-example.com",
    "http://example-.com",
    "http://sub.-example.com",
    "http://example.com-",
    "http://-",
]

IPV6_LITERAL_URLS = [
    "http://[::1]/",
    "https://[2001:db8::1]:8443/",
    "http://[::ffff:192.168.0.1]/",
]

MALFORMED_BRACKET_URLS = [
    "http://[::1",
    "http://::1]/",
]

UNSUPPORTED_SCHEME_URLS = [
    "ftp://example.com/file",
    "javascript:alert(1)",
    "file:///etc/passwd",
    "data:text/html,<script>alert(1)</script>",
]

USERINFO_URLS = [
    "https://user:supersecret@example.com",
    "https://user@example.com",
    "http://admin:supersecret@example.com/login",
]

MISSING_HOST_URLS = [
    "https://",
    "http://",
    "http:///only/path",
]

MALFORMED_URLS = [
    "http://exa mple.com",
    "http://example..com",
    "https://256.256.256.256",
    "http://.",
]

UNDERSCORE_HOST_URLS = [
    "http://exam_ple.com",
    "https://test_site.example.com",
]


# --- Accepted inputs --------------------------------------------------------

@pytest.mark.parametrize("url", VALID_URLS)
def test_valid_http_https_are_accepted(url):
    normalized = predict.validate_url(url)
    assert normalized.startswith(("http://", "https://"))


@pytest.mark.parametrize("url", VALID_URLS)
def test_valid_urls_return_a_verdict(url):
    output = predict_url(url)
    assert output["verdict"] in {
        predict.VERDICT_NO_THREAT,
        predict.VERDICT_SUSPICIOUS,
        predict.VERDICT_DANGEROUS,
        predict.VERDICT_UNKNOWN,
    }


def test_scheme_less_input_is_rejected():
    # Unified contract: an explicit http/https scheme is mandatory, so
    # scheme-less input is refused (the historical http-default is dropped).
    with pytest.raises(ValueError) as excinfo:
        predict.validate_url("example.com")
    assert str(excinfo.value) == predict._INVALID_URL_MESSAGE


# --- Rejected inputs --------------------------------------------------------

@pytest.mark.parametrize("url", UNSUPPORTED_SCHEME_URLS)
def test_unsupported_schemes_are_rejected(url):
    with pytest.raises(ValueError) as excinfo:
        predict_url(url)
    assert str(excinfo.value) == predict._UNSUPPORTED_SCHEME_MESSAGE


@pytest.mark.parametrize("url", USERINFO_URLS)
def test_userinfo_is_rejected(url):
    with pytest.raises(ValueError) as excinfo:
        predict_url(url)
    assert str(excinfo.value) == predict._USERINFO_MESSAGE


@pytest.mark.parametrize("url", MISSING_HOST_URLS + MALFORMED_URLS)
def test_missing_or_malformed_host_is_rejected(url):
    with pytest.raises(ValueError) as excinfo:
        predict_url(url)
    assert str(excinfo.value) == predict._INVALID_URL_MESSAGE


# --- Ports ------------------------------------------------------------------

@pytest.mark.parametrize("url", VALID_PORT_URLS)
def test_valid_ports_are_accepted(url):
    assert predict.validate_url(url).startswith(("http://", "https://"))


@pytest.mark.parametrize("url", INVALID_PORT_URLS)
def test_invalid_or_out_of_range_ports_are_rejected(url):
    with pytest.raises(ValueError) as excinfo:
        predict_url(url)
    assert str(excinfo.value) == predict._INVALID_URL_MESSAGE


def test_invalid_port_error_does_not_leak_url():
    url = "http://example.com:99999"
    with pytest.raises(ValueError) as excinfo:
        predict_url(url)
    assert url not in str(excinfo.value)


# --- Hyphen-edged hostname labels -------------------------------------------

@pytest.mark.parametrize("url", HYPHEN_LABEL_URLS)
def test_hyphen_edged_labels_are_rejected(url):
    with pytest.raises(ValueError) as excinfo:
        predict_url(url)
    assert str(excinfo.value) == predict._INVALID_URL_MESSAGE


@pytest.mark.parametrize(
    "url", ["http://ex-ample.com", "https://my-site.co.in"]
)
def test_inner_hyphens_are_accepted(url):
    assert predict.validate_url(url).startswith(("http://", "https://"))


# --- Underscores in hostnames -----------------------------------------------

@pytest.mark.parametrize("url", UNDERSCORE_HOST_URLS)
def test_underscore_hostnames_are_rejected(url):
    with pytest.raises(ValueError) as excinfo:
        predict_url(url)
    assert str(excinfo.value) == predict._INVALID_URL_MESSAGE


# --- IPv6 literals (contract decision: valid IPv6 is preserved) -------------

@pytest.mark.parametrize("url", IPV6_LITERAL_URLS)
def test_valid_ipv6_literals_are_accepted(url):
    # The project specification does not prohibit IPv6, so a well-formed IPv6
    # literal host must pass validation rather than be refused.
    assert predict.validate_url(url).startswith(("http://", "https://"))


@pytest.mark.parametrize("url", MALFORMED_BRACKET_URLS)
def test_malformed_ipv6_brackets_are_rejected(url):
    with pytest.raises(ValueError) as excinfo:
        predict_url(url)
    assert str(excinfo.value) == predict._INVALID_URL_MESSAGE


# --- No credential leakage --------------------------------------------------

@pytest.mark.parametrize("url", USERINFO_URLS)
def test_error_message_does_not_leak_url_or_credentials(url):
    with pytest.raises(ValueError) as excinfo:
        predict_url(url)
    message = str(excinfo.value)
    assert url not in message
    assert "supersecret" not in message
