from urllib.parse import urlparse


SENSITIVE_PATH_KEYWORDS = [
    "login",
    "signin",
    "verify",
    "account",
    "payment",
    "checkout",
    "password",
]

# Verdicts that warn the user. Every one of these must carry at least one
# evidence-based reason.
WARNING_VERDICTS = {"SUSPICIOUS", "DANGEROUS"}


# Reasons are only ever emitted from signals that were actually observed in
# the feature vector, the model score, or an explicit pipeline event. Nothing
# is invented.
_IP_HOST = {
    "code": "IP_HOST",
    "label": "This link uses an IP address instead of a domain name."
}

_NO_HTTPS_SENSITIVE = {
    "code": "NO_HTTPS_SENSITIVE",
    "label": "This link uses HTTP for a sensitive account or payment-related action."
}

_AT_SYMBOL = {
    "code": "AT_SYMBOL",
    "label": "This link contains an '@' symbol, which can be used to hide the real destination website."
}

_SUSPICIOUS_KEYWORDS = {
    "code": "SUSPICIOUS_KEYWORDS",
    "label": "This link contains wording commonly used in phishing (for example 'login', 'verify' or 'account')."
}

_NO_HTTPS = {
    "code": "NO_HTTPS",
    "label": "This link does not use a secure HTTPS connection."
}

_MODEL_HIGH_RISK = {
    "code": "MODEL_HIGH_RISK",
    "label": "The detection model rated this link as high risk."
}

_MODEL_MEDIUM_RISK = {
    "code": "MODEL_MEDIUM_RISK",
    "label": "The detection model rated this link as possibly risky."
}

_APEX_AMBIGUOUS = {
    "code": "APEX_AMBIGUOUS",
    "label": "This address has no subdomain and no other warning signs were found, so it could not be verified."
}

_MODEL_UNAVAILABLE = {
    "code": "MODEL_UNAVAILABLE",
    "label": "The analysis model was unavailable, so this link could not be verified."
}

_ALLOWLISTED_VERIFIED_DOMAIN = {
    "code": "ALLOWLISTED_VERIFIED_DOMAIN",
    "label": "This link is an exact match for a verified legitimate domain."
}


def _is_positive_int(value):
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and value > 0
    )


def generate_reasons(features, url=None, verdict=None, cause=None):
    if not isinstance(features, dict):
        features = {}

    reasons = []
    emitted_codes = set()

    def add(reason):
        if reason["code"] not in emitted_codes:
            emitted_codes.add(reason["code"])
            reasons.append({
                "code": reason["code"],
                "label": reason["label"],
            })

    # Always-grounded structural signals.
    if features.get("ip_address") == 1:
        add(_IP_HOST)

    # HTTP warning only for sensitive-action paths.
    if features.get("https") == 0 and isinstance(url, str) and url.strip():
        parsed_url = urlparse(url if "://" in url else "http://" + url)
        path = parsed_url.path.lower()

        if any(keyword in path for keyword in SENSITIVE_PATH_KEYWORDS):
            add(_NO_HTTPS_SENSITIVE)

    if verdict in WARNING_VERDICTS:
        if features.get("at_symbol") == 1:
            add(_AT_SYMBOL)

        if _is_positive_int(features.get("suspicious_keyword_count")):
            add(_SUSPICIOUS_KEYWORDS)

        if features.get("https") == 0:
            add(_NO_HTTPS)

        # A warning verdict must never be returned without a reason.
        if not reasons:
            add(
                _MODEL_HIGH_RISK
                if verdict == "DANGEROUS"
                else _MODEL_MEDIUM_RISK
            )

    elif verdict == "UNKNOWN":
        if cause == "APEX_AMBIGUOUS":
            add(_APEX_AMBIGUOUS)
        else:
            add(_MODEL_UNAVAILABLE)

    elif verdict == "NO_THREAT_DETECTED" and cause == "VERIFIED_ALLOWLIST":
        add(_ALLOWLISTED_VERIFIED_DOMAIN)

    return reasons
