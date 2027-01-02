import ipaddress
import re
from pathlib import Path
from urllib.parse import urlparse

import joblib
import pandas as pd
import tldextract

from backend.feature_extraction import extract_features, FEATURE_NAMES
from backend.reason_mapping import generate_reasons


# Runtime assets are resolved against the repository root rather than the
# process working directory, so the API keeps its model, allowlist and Public
# Suffix List even when Uvicorn is started from another directory.
_REPO_ROOT = Path(__file__).resolve().parent.parent

MODEL_PATH = _REPO_ROOT / "models" / "phishing_model.joblib"
VERIFIED_DOMAINS_PATH = _REPO_ROOT / "dataset" / "curated_legitimate_apex_v1.csv"

# The production model file has no embedded version string.
DEFAULT_MODEL_VERSION = "phishing-model-v1"

# Verdict thresholds (provisional, from the candidate dataset preparation plan).
T_LOW = 0.30
T_HIGH = 0.70

VERDICT_NO_THREAT = "NO_THREAT_DETECTED"
VERDICT_SUSPICIOUS = "SUSPICIOUS"
VERDICT_DANGEROUS = "DANGEROUS"
VERDICT_UNKNOWN = "UNKNOWN"


# --- URL contract (P4-01 / B-03) -------------------------------------------
# One authoritative, purely lexical URL validator shared by the API boundary
# (backend/main.py) and the inference layer (this module). The submitted URL is
# never fetched or resolved, and it is never echoed back in an error message, so
# embedded credentials or tokens cannot leak.
#
# Frozen contract: http/https only; scheme-less input is rejected; leading or
# trailing whitespace is rejected; embedded userinfo is rejected; a real
# hostname, a valid port and a maximum length of 2048 characters are enforced.
# Valid IPv6 literal hosts are preserved because the project specification does
# not prohibit them.
_MAX_URL_LENGTH = 2048
_ALLOWED_SCHEMES = {"http", "https"}

_SCHEME_WITH_AUTHORITY_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*)://")
_SCHEME_OPAQUE_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*):")
_HOSTNAME_RE = re.compile(r"^[a-z0-9.\-]+$")

_INVALID_URL_MESSAGE = "Please provide a valid URL."
_UNSUPPORTED_SCHEME_MESSAGE = "Only http:// and https:// URLs are supported."
_USERINFO_MESSAGE = "URLs containing a username or password are not supported."


def _is_valid_host(host):
    """Lexical hostname check. Performs no DNS or network access.

    Accepts a valid IPv4/IPv6 literal or a well-formed DNS hostname. Rejects
    malformed hostnames, invalid IPv4 addresses and invalid hostname labels.
    """
    if not host or len(host) > 253:
        return False

    # A valid IP literal (IPv4 or IPv6) is accepted by the stdlib parser.
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass

    if ".." in host:
        return False

    labels = host.split(".")

    if any(not label or len(label) > 63 for label in labels):
        return False

    # RFC 1123: a label must not begin or end with a hyphen.
    if any(label.startswith("-") or label.endswith("-") for label in labels):
        return False

    # An all-numeric host that is not a valid IPv4 address is rejected
    # (e.g. 256.256.256.256).
    if all(label.isdigit() for label in labels):
        return False

    return _HOSTNAME_RE.match(host) is not None


def validate_url(url):
    """Validate the frozen URL contract and return the URL unchanged.

    Raises ValueError with a static (non-echoing) message when the URL is
    rejected. Never fetches or resolves the submitted URL.
    """
    if not isinstance(url, str) or not url:
        raise ValueError(_INVALID_URL_MESSAGE)

    if len(url) > _MAX_URL_LENGTH:
        raise ValueError(_INVALID_URL_MESSAGE)

    # Reject leading/trailing (and any embedded) whitespace or control chars.
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise ValueError(_INVALID_URL_MESSAGE)

    # An explicit http/https scheme is required: scheme-less input is rejected.
    authority = _SCHEME_WITH_AUTHORITY_RE.match(url)

    if not authority:
        if _SCHEME_OPAQUE_RE.match(url):
            raise ValueError(_UNSUPPORTED_SCHEME_MESSAGE)

        raise ValueError(_INVALID_URL_MESSAGE)

    if authority.group(1).lower() not in _ALLOWED_SCHEMES:
        raise ValueError(_UNSUPPORTED_SCHEME_MESSAGE)

    try:
        parsed = urlparse(url)
    except ValueError:
        # urllib raises on a malformed bracketed host; keep the message static
        # so the submitted URL is never echoed back.
        raise ValueError(_INVALID_URL_MESSAGE)

    if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
        raise ValueError(_UNSUPPORTED_SCHEME_MESSAGE)

    if parsed.username is not None or parsed.password is not None:
        raise ValueError(_USERINFO_MESSAGE)

    host = parsed.hostname or ""

    if parsed.netloc.startswith("["):
        # IPv6 literal host — preserved (the specification does not ban IPv6).
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            raise ValueError(_INVALID_URL_MESSAGE)
    elif not host:
        raise ValueError(_INVALID_URL_MESSAGE)

    # Force port parsing; urllib raises on a malformed or out-of-range port.
    try:
        port = parsed.port
    except ValueError:
        raise ValueError(_INVALID_URL_MESSAGE)

    # An empty port (trailing colon, e.g. "http://host:") is rejected instead
    # of being silently dropped, so the authority is never ambiguous.
    if port is None and parsed.netloc.endswith(":"):
        raise ValueError(_INVALID_URL_MESSAGE)

    if port is not None and not 1 <= port <= 65535:
        raise ValueError(_INVALID_URL_MESSAGE)

    host = host.lower().rstrip(".")

    if not _is_valid_host(host):
        raise ValueError(_INVALID_URL_MESSAGE)

    return url


# Registered-domain extraction uses the fixed Public Suffix List already used
# for domain-disjoint training, so allowlist matching follows real suffix rules.
_PSL_PATH = (_REPO_ROOT / "dataset" / "public_suffix_list.dat").resolve()

_extractor = tldextract.TLDExtract(
    suffix_list_urls=(_PSL_PATH.as_uri(),),
    fallback_to_snapshot=False,
)

# Loaded once (at application startup via load_model) and reused per request.
_MODEL = None
_FEATURE_NAMES = None
_MODEL_VERSION = None
_VERIFIED_DOMAINS = None


def _extract_host(url):
    """Return the low-level host from a URL, or "" when there is none."""
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = parsed.hostname
    return host.lower().rstrip(".") if host else ""


def _registered_domain(host):
    """Return the PSL registrable domain for a host ("" for IPs/empty)."""
    if not host:
        return ""

    try:
        ipaddress.ip_address(host)
        return ""
    except ValueError:
        pass

    result = _extractor(host)

    if result.top_domain_under_public_suffix:
        return result.top_domain_under_public_suffix.lower()

    return host.lower()


def _load_verified_domains():
    """Load the independently verified legitimate apex domains (once)."""
    global _VERIFIED_DOMAINS

    if _VERIFIED_DOMAINS is None:
        domains = set()

        if VERIFIED_DOMAINS_PATH.exists():
            frame = pd.read_csv(VERIFIED_DOMAINS_PATH)

            for _, row in frame.iterrows():
                status = str(row.get("Verification_Status", "")).strip().upper()

                if status != "VERIFIED":
                    continue

                try:
                    is_legit = int(row.get("label", 0)) == 1
                except (TypeError, ValueError):
                    is_legit = False

                if not is_legit:
                    continue

                registered = _registered_domain(
                    _extract_host(str(row.get("URL", "")))
                )

                if registered:
                    domains.add(registered)

        _VERIFIED_DOMAINS = domains

    return _VERIFIED_DOMAINS


def _is_verified_allowlisted(host):
    """Allow only an exact verified apex domain or its plain "www." host.

    Deeper subdomains, lookalikes, userinfo tricks and suffix tricks are all
    rejected because the resolved registrable domain must equal the host.
    """
    verified = _load_verified_domains()

    if not verified or not host:
        return False

    host = host.lower().rstrip(".")
    candidate = host[4:] if host.startswith("www.") else host
    registered = _registered_domain(candidate)

    if not registered:
        return False

    return candidate == registered and registered in verified


def _is_apex(host, features):
    """True when the host has no subdomain (the model's known bias region)."""
    if features.get("subdomain_count") == 0:
        return True

    return bool(host) and host == _registered_domain(host)


def load_model():
    """Load the model exactly once and cache it for later requests."""
    global _MODEL, _FEATURE_NAMES, _MODEL_VERSION

    if _MODEL is None:
        if not MODEL_PATH.exists():
            raise FileNotFoundError(
                "Trained model not found. Train the model first."
            )

        saved_data = joblib.load(MODEL_PATH)

        _MODEL = saved_data["model"]
        _FEATURE_NAMES = saved_data.get("feature_names", FEATURE_NAMES)
        _MODEL_VERSION = saved_data.get(
            "model_version", DEFAULT_MODEL_VERSION
        )

    return _MODEL, _FEATURE_NAMES


def get_model_version():
    return _MODEL_VERSION or DEFAULT_MODEL_VERSION


def _classify(phishing_probability):
    if phishing_probability >= T_HIGH:
        return VERDICT_DANGEROUS

    if phishing_probability >= T_LOW:
        return VERDICT_SUSPICIOUS

    return VERDICT_NO_THREAT


def _apply_apex_guard(host, features, verdict):
    """Guard against the documented apex feature collision.

    At the apex the model cannot tell legitimate domains from phishing ones
    (identical feature vectors). Without independent corroboration a DANGEROUS
    model result is downgraded to UNKNOWN rather than trusted.
    """
    if verdict != VERDICT_DANGEROUS or not _is_apex(host, features):
        return verdict, None

    keyword_count = features.get("suspicious_keyword_count")

    corroborating = (
        features.get("at_symbol") == 1
        or features.get("ip_address") == 1
        or (
            isinstance(keyword_count, int)
            and not isinstance(keyword_count, bool)
            and keyword_count > 0
        )
    )

    if corroborating:
        return verdict, None

    return VERDICT_UNKNOWN, "APEX_AMBIGUOUS"


def _build_result(url, verdict, score, reasons):
    # Legacy compatibility: existing clients understand only "Phishing" /
    # "No threat detected". Anything that is not a confident, verified
    # NO_THREAT_DETECTED is reported conservatively (never fail open).
    if verdict == VERDICT_NO_THREAT:
        prediction, result = 0, "No threat detected"
    else:
        prediction, result = 1, "Phishing"

    return {
        "url": url,
        "verdict": verdict,
        "score": score,
        "model_version": get_model_version(),
        "prediction": prediction,
        "result": result,
        "phishing_probability": score,
        "reasons": reasons,
    }


def predict_url(url):
    # Enforce the shared URL contract first (fail fast, before any model work).
    url = validate_url(url)

    host = _extract_host(url)

    if not host:
        raise ValueError(_INVALID_URL_MESSAGE)

    # Best-effort raw model score. The value is never rescaled; it is only
    # used for verdict thresholds and left unchanged in the response.
    score = None
    features = None

    try:
        model, feature_names = load_model()

        features = extract_features(url)

        input_data = pd.DataFrame([features], columns=feature_names)
        probabilities = model.predict_proba(input_data)[0]
        phishing_probability = float(
            probabilities[list(model.classes_).index(1)]
        )
        score = round(phishing_probability, 4)

    except Exception:
        score = None

    # Channel C: model/API failure -> fail-safe UNKNOWN (never fail open).
    # Checked before the allowlist so a service failure can never yield a safe
    # verdict, even for a verified domain.
    if score is None:
        reasons = generate_reasons(
            {},
            url,
            verdict=VERDICT_UNKNOWN,
            cause="MODEL_UNAVAILABLE",
        )
        return _build_result(url, VERDICT_UNKNOWN, None, reasons)

    # Channel B: verified-domain allowlist (independent of the model).
    if _is_verified_allowlisted(host):
        reasons = generate_reasons(
            features or {},
            url,
            verdict=VERDICT_NO_THREAT,
            cause="VERIFIED_ALLOWLIST",
        )
        return _build_result(url, VERDICT_NO_THREAT, 0.01, reasons)

    # Channel A: model decision with the apex-ambiguity guard.
    verdict = _classify(score)
    verdict, cause = _apply_apex_guard(host, features, verdict)
    reasons = generate_reasons(features, url, verdict=verdict, cause=cause)

    return _build_result(url, verdict, score, reasons)
