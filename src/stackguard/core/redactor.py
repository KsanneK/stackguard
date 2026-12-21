from __future__ import annotations

import re
from typing import Any

_SENSITIVE_KEYS = frozenset({
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "apikey",
    "secret",
    "password",
    "passwd",
    "authorization",
    "cookie",
    "set-cookie",
    "private_key",
    "client_secret",
})

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # Bearer / Authorization tokens
    (re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE), r"\1[REDACTED_TOKEN]"),
    # URL basic-auth credentials (scheme://user:pass@host)
    (re.compile(r"([a-zA-Z][a-zA-Z0-9+\-.]*://)[^\s:@/]+:[^\s@/]+@"), r"\1[REDACTED_CREDENTIALS]@"),
    # Common API token prefixes
    (re.compile(r"\b(?:sk-[A-Za-z0-9\-_]{12,}|ghp_[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+)\b"), "[REDACTED_TOKEN]"),
    # Generic key/token/password assignments
    (re.compile(r"(?i)\b(token|api_key|apikey|secret|password|passwd|authorization|x-api-key)\s*[:=]\s*['\"]?[^\s'\",}]+['\"]?"), r"\1=[REDACTED]"),
    # RFC 1918 private IPv4 addresses
    (re.compile(r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b"), "[REDACTED_IP]"),
]


def redact_text(text: str) -> str:
    """Mask secrets, tokens, credentials, and private IPs before egress or replay storage."""
    result = text
    for pattern, replacement in _PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def redact_data(data: Any) -> Any:
    """Recursively redact sensitive dictionary keys and string values."""
    if isinstance(data, str):
        return redact_text(data)
    if isinstance(data, list):
        return [redact_data(item) for item in data]
    if isinstance(data, dict):
        redacted: dict[str, Any] = {}
        for key, value in data.items():
            if isinstance(key, str) and key.lower() in _SENSITIVE_KEYS:
                redacted[key] = "[REDACTED]"
            else:
                redacted[key] = redact_data(value)
        return redacted
    return data
