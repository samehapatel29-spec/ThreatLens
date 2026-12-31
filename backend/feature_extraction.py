from urllib.parse import urlparse
import ipaddress
import re

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "account", "secure",
    "update", "password", "banking", "signin",
    "confirm", "wallet", "free", "bonus",
    "support", "payment", "webscr"
]

FEATURE_NAMES = [
    "url_length",
    "hostname_length",
    "path_length",
    "dot_count",
    "hyphen_count",
    "at_symbol",
    "https",
    "ip_address",
    "subdomain_count",
    "digit_count",
    "suspicious_keyword_count",
    "query_length",
    "special_character_count"
]


def extract_features(url):
    url = url.strip()

    if not url:
        raise ValueError("URL cannot be empty")

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url

    parsed = urlparse(url)

    # Normalize root homepage URLs
    if parsed.path == "/" and not parsed.query and not parsed.fragment:
        url = f"{parsed.scheme}://{parsed.netloc}"
        parsed = urlparse(url)

    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""

    try:
        ipaddress.ip_address(hostname)
        is_ip = 1
    except ValueError:
        is_ip = 0

    domain_parts = hostname.split(".") if hostname else []
    subdomain_count = max(0, len(domain_parts) - 2)

    suspicious_count = sum(
        keyword in url.lower()
        for keyword in SUSPICIOUS_KEYWORDS
    )

    features = {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "dot_count": url.count("."),
        "hyphen_count": url.count("-"),
        "at_symbol": int("@" in url),
        "https": int(parsed.scheme.lower() == "https"),
        "ip_address": is_ip,
        "subdomain_count": subdomain_count,
        "digit_count": sum(char.isdigit() for char in url),
        "suspicious_keyword_count": suspicious_count,
        "query_length": len(query),
        "special_character_count": sum(
            not char.isalnum() for char in url
        )
    }

    return features