import ipaddress
import logging
import math
import os
import re
from typing import Any, List, Literal
from urllib.parse import urlsplit
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator

from backend.feature_extraction import extract_features
from backend.predict import (
    get_inference_timeout_seconds,
    predict_url,
    predict_url_with_timeout,
)
from backend.reason_mapping import generate_reasons

_DEFAULT_PREDICT_URL = predict_url


logger = logging.getLogger("threatlens.api")

API_VERSION = "1.1.0"
MAX_URL_LENGTH = 2048

# Verified probability thresholds must be confirmed by the ML developer.
# Keep as None until validated thresholds are provided; never invent them.
VERIFIED_LOW_RISK_THRESHOLD: float | None = None
VERIFIED_HIGH_RISK_THRESHOLD: float | None = None

_HOSTNAME_LABEL_RE = re.compile(
    r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"
)
_ALLOWED_MODEL_VERSION_RE = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")

DEFAULT_ALLOWED_ORIGINS = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:5500",
    "http://127.0.0.1:5500",
    "http://localhost:8000",
    "http://127.0.0.1:8000",
]


def _get_allowed_origins() -> List[str]:
    raw = os.getenv("THREATLENS_ALLOWED_ORIGINS", "")
    if not raw.strip():
        return list(DEFAULT_ALLOWED_ORIGINS)
    return [origin.strip() for origin in raw.split(",") if origin.strip()]


# --------------------------------------------------
# 1. FastAPI Application
# --------------------------------------------------

app = FastAPI(
    title="ThreatLens API",
    description="AI-powered phishing URL detection system",
    version=API_VERSION,
)


# --------------------------------------------------
# 2. Middleware (CORS & Security Headers)
# --------------------------------------------------

app.add_middleware(
    CORSMiddleware,
    allow_origins=_get_allowed_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    return response


# --------------------------------------------------
# 3. Exceptions
# --------------------------------------------------

class URLValidationError(ValueError):
    """Raised for invalid user-submitted URLs (maps to HTTP 400)."""


class InferenceOutputError(RuntimeError):
    """Raised when model output is missing, malformed, or out of range."""


# --------------------------------------------------
# 4. Request & Response Schemas
# --------------------------------------------------

Verdict = Literal[
    "NO_THREAT_DETECTED",
    "SUSPICIOUS",
    "DANGEROUS",
    "UNKNOWN",
]

ReasonCode = Literal[
    "IP_HOST",
    "NO_HTTPS",
    "AT_SYMBOL",
    "SUSPICIOUS_KEYWORDS",
]

REASON_LABELS: dict[ReasonCode, str] = {
    "IP_HOST": "IP address used as hostname",
    "NO_HTTPS": "Connection does not use HTTPS",
    "AT_SYMBOL": "URL contains an @ symbol",
    "SUSPICIOUS_KEYWORDS": "URL contains suspicious keywords",
}

_MAPPER_REASON_CODE_ALIASES: dict[str, ReasonCode] = {
    "IP_HOST": "IP_HOST",
    "NO_HTTPS": "NO_HTTPS",
    "NO_HTTPS_SENSITIVE": "NO_HTTPS",
    "AT_SYMBOL": "AT_SYMBOL",
    "SUSPICIOUS_KEYWORDS": "SUSPICIOUS_KEYWORDS",
}


class URLRequest(BaseModel):
    url: str = Field(
        min_length=1,
        max_length=MAX_URL_LENGTH,
        description="Full HTTP or HTTPS URL to analyze.",
    )
    client_version: str = Field(
        min_length=1,
        max_length=30,
        description="Client application version string.",
    )

    @field_validator("client_version")
    @classmethod
    def validate_client_version(cls, value: str) -> str:
        if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("client_version must not contain whitespace or control characters.")
        return value


class Reason(BaseModel):
    code: ReasonCode
    label: str


class AnalysisResponse(BaseModel):
    request_id: str
    verdict: Verdict
    score: float | None
    model_version: str
    reasons: List[Reason]


# --------------------------------------------------
# 5. URL Validation (Strictly Offline / No Prepending)
# --------------------------------------------------

def _validate_netloc_port(netloc: str) -> None:
    """Validate optional port syntax and range without resolving or connecting."""
    if netloc.startswith("["):
        closing_bracket = netloc.find("]")
        if closing_bracket == -1:
            raise URLValidationError("Malformed URL: invalid IPv6 host.")
        remainder = netloc[closing_bracket + 1 :]
        if remainder == "":
            return
        if not remainder.startswith(":"):
            raise URLValidationError("Malformed URL.")
        port_str = remainder[1:]
    else:
        if ":" not in netloc:
            return
        parts = netloc.split(":")
        if len(parts) != 2:
            raise URLValidationError("Invalid URL port.")
        port_str = parts[1]

    if not port_str or not port_str.isascii() or not port_str.isdigit():
        raise URLValidationError("Invalid URL port.")

    port = int(port_str)
    if not (1 <= port <= 65535):
        raise URLValidationError("Invalid URL port.")


def _validate_hostname(hostname: str) -> bool:
    """Validate hostname format offline. Returns True if hostname is an IP literal."""
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        pass

    if len(hostname) > 253 or hostname.startswith(".") or hostname.endswith("."):
        raise URLValidationError("Invalid URL: hostname is malformed.")

    labels = hostname.split(".")
    if any(not label or not _HOSTNAME_LABEL_RE.match(label) for label in labels):
        raise URLValidationError("Invalid URL: hostname is malformed.")

    return False


def validate_url(url: str) -> bool:
    """Validate URL strictly without prepending a scheme or making network calls.

    Returns True when the validated hostname is a raw IP address, False otherwise.
    Raises URLValidationError with static client-safe messages on invalid input.
    """
    if not isinstance(url, str) or not url:
        raise URLValidationError("URL must not be empty.")

    if len(url) > MAX_URL_LENGTH:
        raise URLValidationError("URL exceeds maximum allowed length of 2048 characters.")

    # Check whitespace and control characters BEFORE urlsplit so none are stripped silently.
    if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in url):
        raise URLValidationError("URL must not contain whitespace or control characters.")

    # Reject scheme-less inputs and schemes missing '//' without auto-prepending.
    if not url.lower().startswith(("http://", "https://")):
        raise URLValidationError("Only HTTP and HTTPS URLs are allowed.")

    try:
        parsed_url = urlsplit(url)
    except ValueError:
        raise URLValidationError("Malformed URL.") from None

    if parsed_url.scheme not in ("http", "https"):
        raise URLValidationError("Only HTTP and HTTPS URLs are allowed.")

    if not parsed_url.netloc:
        raise URLValidationError("Invalid URL: hostname is missing.")

    if "\\" in parsed_url.netloc:
        raise URLValidationError("Malformed URL.")

    # Reject any userinfo including empty forms such as 'https://@example.com'.
    if (
        "@" in parsed_url.netloc
        or parsed_url.username is not None
        or parsed_url.password is not None
    ):
        raise URLValidationError("URLs containing user information are not allowed.")

    _validate_netloc_port(parsed_url.netloc)

    try:
        _ = parsed_url.port
    except ValueError:
        raise URLValidationError("Invalid URL port.") from None

    hostname = parsed_url.hostname
    if not hostname:
        raise URLValidationError("Invalid URL: hostname is missing.")

    return _validate_hostname(hostname)


# --------------------------------------------------
# 6. Prediction Parsing, Verdict Mapping & Reasons
# --------------------------------------------------

def _parse_prediction_result(result: Any) -> tuple[int, float, str]:
    if not isinstance(result, dict):
        raise InferenceOutputError("Prediction result must be a dictionary.")

    if "prediction" not in result or "phishing_probability" not in result:
        raise InferenceOutputError("Prediction result missing required fields.")

    raw_prediction = result["prediction"]
    raw_probability = result["phishing_probability"]

    if isinstance(raw_prediction, (bool, str, bytes)):
        raise InferenceOutputError("Invalid prediction class type.")

    try:
        prediction_float = float(raw_prediction)
    except (TypeError, ValueError):
        raise InferenceOutputError("Invalid prediction class value.") from None

    if not math.isfinite(prediction_float) or prediction_float not in (0.0, 1.0):
        raise InferenceOutputError("Invalid prediction class.")

    prediction = int(prediction_float)

    if isinstance(raw_probability, (bool, str, bytes)):
        raise InferenceOutputError("Invalid prediction probability type.")

    try:
        probability = float(raw_probability)
    except (TypeError, ValueError):
        raise InferenceOutputError("Invalid prediction probability value.") from None

    if not math.isfinite(probability) or not (0.0 <= probability <= 1.0):
        raise InferenceOutputError("Invalid prediction probability range.")

    raw_version = result.get("model_version")
    if isinstance(raw_version, str) and _ALLOWED_MODEL_VERSION_RE.match(raw_version.strip()):
        model_version = raw_version.strip()
    else:
        model_version = "unverified"

    return prediction, probability, model_version


def _map_verdict(prediction: int, probability: float) -> Verdict:
    """Map validated model output to a verdict without inventing thresholds."""
    low = VERIFIED_LOW_RISK_THRESHOLD
    high = VERIFIED_HIGH_RISK_THRESHOLD

    if low is None or high is None:
        return "UNKNOWN"

    if not (0.0 <= low < high <= 1.0):
        return "UNKNOWN"

    if probability >= high and prediction == 1:
        return "DANGEROUS"

    if probability <= low and prediction == 0:
        return "NO_THREAT_DETECTED"

    return "SUSPICIOUS"


def _build_reasons(url: str, is_ip_host: bool) -> List[Reason]:
    """Return deduplicated, API-supported reasons backed by actual URL features."""
    reasons: List[Reason] = []
    seen_codes: set[ReasonCode] = set()

    def _add_reason(code: ReasonCode) -> None:
        if code not in seen_codes:
            seen_codes.add(code)
            reasons.append(Reason(code=code, label=REASON_LABELS[code]))

    if is_ip_host:
        _add_reason("IP_HOST")

    features = extract_features(url)
    raw_reasons = generate_reasons(features, url=url)
    if isinstance(raw_reasons, list):
        for entry in raw_reasons:
            if not isinstance(entry, dict):
                continue
            raw_code = entry.get("code")
            if not isinstance(raw_code, str):
                continue
            mapped_code = _MAPPER_REASON_CODE_ALIASES.get(raw_code)
            if mapped_code is not None:
                _add_reason(mapped_code)

    return reasons


def _unknown_response(request_id: str) -> AnalysisResponse:
    return AnalysisResponse(
        request_id=request_id,
        verdict="UNKNOWN",
        score=None,
        model_version="unavailable",
        reasons=[],
    )


# --------------------------------------------------
# 7. Health Endpoints
# --------------------------------------------------

@app.get("/")
def home():
    return {
        "message": "ThreatLens API is running!",
        "version": API_VERSION,
        "status": "active",
    }


@app.get("/health")
def health_check():
    return {
        "status": "ok",
        "service": "ThreatLens API",
        "version": API_VERSION,
    }


# --------------------------------------------------
# 8. URL Analysis Endpoint
# --------------------------------------------------

@app.post(
    "/api/v1/analyze",
    response_model=AnalysisResponse,
)
def analyze_url(request: URLRequest):
    request_id = str(uuid4())

    # Step 1: Strictly validate user input (invalid input -> HTTP 400).
    try:
        is_ip_host = validate_url(request.url)
    except URLValidationError as error:
        logger.info("request_id=%s status=400 reason=invalid_url", request_id)
        raise HTTPException(status_code=400, detail=str(error)) from None

    # Step 2: Run ML inference & validate output (any failure -> fail-safe UNKNOWN).
    try:
        if predict_url is _DEFAULT_PREDICT_URL:
            result = predict_url_with_timeout(
                request.url,
                timeout_seconds=get_inference_timeout_seconds(),
            )
        else:
            result = predict_url(request.url)
        prediction, phishing_probability, model_version = _parse_prediction_result(result)
        verdict = _map_verdict(prediction, phishing_probability)
        reasons = _build_reasons(url=request.url, is_ip_host=is_ip_host)

        logger.info(
            "request_id=%s status=200 verdict=%s model_version=%s",
            request_id,
            verdict,
            model_version,
        )

        return AnalysisResponse(
            request_id=request_id,
            verdict=verdict,
            score=round(phishing_probability, 4),
            model_version=model_version,
            reasons=reasons,
        )
    except FileNotFoundError:
        logger.warning("request_id=%s status=200 verdict=UNKNOWN reason=model_missing", request_id)
        return _unknown_response(request_id)
    except InferenceOutputError:
        logger.warning("request_id=%s status=200 verdict=UNKNOWN reason=invalid_model_output", request_id)
        return _unknown_response(request_id)
    except Exception as error:
        # Never expose internal exception details, tracebacks, or raw submitted URLs.
        logger.error(
            "request_id=%s status=200 verdict=UNKNOWN reason=inference_error error_type=%s",
            request_id,
            type(error).__name__,
        )
        return _unknown_response(request_id)
