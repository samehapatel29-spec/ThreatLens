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


def generate_reasons(features, url=None):
    if not isinstance(features, dict):
        return []

    reasons = []

    if features.get("ip_address") == 1:
        reasons.append({
            "code": "IP_HOST",
            "label": "This link uses an IP address instead of a domain name."
        })

    # HTTP warning only for sensitive-action paths
    if features.get("https") == 0 and isinstance(url, str) and url.strip():
        parsed_url = urlparse(url if "://" in url else "http://" + url)
        path = parsed_url.path.lower()

        if any(keyword in path for keyword in SENSITIVE_PATH_KEYWORDS):
            reasons.append({
                "code": "NO_HTTPS_SENSITIVE",
                "label": "This link uses HTTP for a sensitive account or payment-related action."
            })

    at_symbol = features.get("at_symbol")
    if not isinstance(at_symbol, bool) and at_symbol == 1:
        reasons.append({
            "code": "AT_SYMBOL",
            "label": "URL contains an @ symbol"
        })

    # Provisional explanatory heuristic (not a validated ML verdict threshold).
    keyword_count = features.get("suspicious_keyword_count")
    if (
        not isinstance(keyword_count, bool)
        and isinstance(keyword_count, (int, float))
        and keyword_count >= 2
    ):
        reasons.append({
            "code": "SUSPICIOUS_KEYWORDS",
            "label": "URL contains suspicious keywords"
        })

    return reasons