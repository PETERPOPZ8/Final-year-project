import re
from urllib.parse import urlsplit

EMAIL_REGEX = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


def is_valid_email(value: str) -> bool:
    return bool(value and len(value) <= 255 and EMAIL_REGEX.match(value.strip()))


def validate_password_strength(password: str) -> tuple[bool, str]:
    if not password or len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if len(password) > 128:
        return False, "Password must be 128 characters or fewer."
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    if not (has_upper and has_lower and has_digit):
        return (
            False,
            "Password must include at least one uppercase letter, one lowercase letter, and one digit.",
        )
    return True, ""


def validate_url_input(raw_url: str, max_length: int = 2048) -> tuple[bool, str, str]:
    url = (raw_url or "").strip()
    if not url:
        return False, "", "Please enter a URL to analyze."
    if len(url) > max_length:
        return False, "", f"URL exceeds maximum length of {max_length} characters."
    if any(ch.isspace() for ch in url):
        return False, "", "URL cannot contain spaces."

    normalized = url if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url) else f"https://{url}"
    try:
        parsed = urlsplit(normalized)
    except ValueError:
        return False, "", "Invalid URL syntax."

    if parsed.scheme.lower() not in ("http", "https"):
        return False, "", "Only HTTP and HTTPS URLs are supported."
    if not parsed.hostname or "." not in parsed.hostname and not _looks_like_ipv4(parsed.hostname):
        return False, "", "URL must contain a valid domain name or IP address."
    return True, url, ""


def _looks_like_ipv4(host: str) -> bool:
    parts = host.split(".")
    if len(parts) != 4:
        return False
    return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)
