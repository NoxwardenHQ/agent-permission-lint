"""Secret detection and masking.

Nothing in this module returns a full secret value. ``mask`` and ``redact``
are used for every value that appears in a report.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit


@dataclass(frozen=True)
class SecretPattern:
    label: str
    regex: re.Pattern
    prefix_len: int  # number of leading characters that are a public format prefix


def _p(label: str, pattern: str, prefix_len: int) -> SecretPattern:
    return SecretPattern(label, re.compile(pattern), prefix_len)


# Ordered from most to least specific.
PATTERNS = [
    _p("private key block", r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----", 0),
    _p("Anthropic API key", r"\bsk-ant-[A-Za-z0-9_\-]{20,}", 7),
    _p("OpenAI API key", r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}", 8),
    _p("OpenAI-style API key", r"\bsk-[A-Za-z0-9]{32,}\b", 3),
    _p("GitHub fine-grained token", r"\bgithub_pat_[A-Za-z0-9_]{60,}", 11),
    _p("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,}", 4),
    _p("GitLab token", r"\bglpat-[A-Za-z0-9_\-]{20,}", 6),
    _p("AWS access key ID", r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", 4),
    _p("Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b", 4),
    _p("Google OAuth client secret", r"\bGOCSPX-[A-Za-z0-9_\-]{20,}", 7),
    _p("Slack token", r"\bxox[abposr]-[A-Za-z0-9\-]{10,}", 5),
    _p("Stripe secret key", r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}", 8),
    _p("npm token", r"\bnpm_[A-Za-z0-9]{36}\b", 4),
    _p("Hugging Face token", r"\bhf_[A-Za-z0-9]{30,}\b", 3),
    _p("SendGrid API key", r"\bSG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}", 3),
    _p("JSON Web Token", r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}", 3),
]

# A value that refers to a secret instead of containing it.
REFERENCE_RE = re.compile(
    r"\$\{[^}]+\}"          # ${VAR}, ${env:VAR}, ${input:id}, ${VAR:-default}
    r"|\$[A-Za-z_][A-Za-z0-9_]*"  # $VAR
    r"|%[A-Za-z_][A-Za-z0-9_]*%"  # %VAR%
    r"|\{\{[^}]+\}\}"        # {{ template }}
    r"|\bop://"              # 1Password secret reference
)

PLACEHOLDER_RE = re.compile(
    r"^(?:<[^>]*>|\[[^\]]*\]|your[\s_\-].*|.*[_\-\s]here|x{4,}|\*{3,}|\.{3,}|changeme|change[_\-]me|"
    r"example|placeholder|redacted|todo|tbd|none|null|true|false|undefined|dummy|test|secret|password|token)$",
    re.IGNORECASE,
)

SECRET_NAME_RE = re.compile(
    r"(?:^|[_\-.])(?:api[_\-]?key|apikey|token|secret|password|passwd|pwd|passphrase|credentials?|"
    r"private[_\-]?key|access[_\-]?key|auth[_\-]?key|client[_\-]?secret|bearer|session[_\-]?key|signing[_\-]?key)"
    r"(?:$|[_\-.])",
    re.IGNORECASE,
)

# Names that contain a secret-like word but hold a location or label, not a secret.
NON_SECRET_SUFFIX_RE = re.compile(
    r"(?:[_\-.])(?:path|file|dir|directory|url|uri|endpoint|host|port|name|user|username|id|region|"
    r"type|scope|scopes|header|env|var|expiry|expires|ttl|length|count|enabled|mode)$",
    re.IGNORECASE,
)

SECRET_FLAG_RE = re.compile(
    r"^--?(?:api[_\-]?key|apikey|token|access[_\-]?token|auth[_\-]?token|secret|client[_\-]?secret|"
    r"password|passwd|pat|bearer|private[_\-]?key|key)$",
    re.IGNORECASE,
)

SECRET_QUERY_PARAMS = {
    "key", "api_key", "apikey", "api-key", "token", "access_token", "auth", "auth_token",
    "secret", "client_secret", "password", "pwd", "sig", "signature", "code",
}

AUTH_SCHEME_RE = re.compile(r"^(?:Bearer|Basic|Token|Bot|ApiKey|Api-Key)\s+", re.IGNORECASE)


def is_reference(value: str) -> bool:
    return bool(REFERENCE_RE.search(value))


def is_placeholder(value: str) -> bool:
    return bool(PLACEHOLDER_RE.match(value.strip()))


def secret_name(name: str) -> bool:
    """True if a key, variable or header name suggests it holds a secret."""
    name = name.strip()
    if name.lower() in {"authorization", "proxy-authorization", "x-api-key", "api-key", "cookie"}:
        return True
    if NON_SECRET_SUFFIX_RE.search(name):
        return False
    return bool(SECRET_NAME_RE.search(name))


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(value)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_TOKENISH_RE = re.compile(r"^[A-Za-z0-9+/=_\-.~]+$")


def looks_high_entropy(value: str) -> bool:
    """Heuristic for a random-looking credential that matches no known format."""
    value = value.strip()
    if len(value) < 20 or len(value) > 512:
        return False
    if not _TOKENISH_RE.match(value) or _UUID_RE.match(value):
        return False
    if value.count(".") >= 2 and not value.startswith("eyJ"):
        return False  # host names, versions
    if "/" in value and not value.endswith("="):
        return False  # paths, package names
    if _HEX_RE.match(value):
        return len(value) >= 32 and shannon_entropy(value) >= 3.0
    classes = sum(bool(re.search(p, value)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]"))
    if classes < 2:
        return False
    return shannon_entropy(value) >= 3.5


@dataclass(frozen=True)
class SecretMatch:
    label: str
    masked: str


def mask(value: str, prefix_len: int = 0) -> str:
    """Return a masked form that shows at most a public format prefix and the length."""
    prefix = value[:prefix_len] if prefix_len and len(value) > prefix_len + 8 else ""
    return f"{prefix}...[{len(value)} chars]"


def find_known(value: str) -> SecretMatch | None:
    for pattern in PATTERNS:
        m = pattern.regex.search(value)
        if m:
            return SecretMatch(pattern.label, mask(m.group(0), pattern.prefix_len))
    return None


def literal_part(value: str) -> str:
    """Strip an auth scheme such as 'Bearer ' from a header value."""
    return AUTH_SCHEME_RE.sub("", value.strip())


def url_secrets(value: str) -> list:
    """Return (label, masked) pairs for credentials embedded in a URL."""
    results = []
    if "://" not in value:
        return results
    try:
        parts = urlsplit(value.strip())
    except ValueError:
        return results
    if parts.password and not is_reference(parts.password) and not is_placeholder(parts.password):
        results.append(("password in URL", mask(parts.password)))
    for key, val in parse_qsl(parts.query, keep_blank_values=False):
        if key.lower() in SECRET_QUERY_PARAMS and len(val) >= 8 and not is_reference(val) and not is_placeholder(val):
            results.append((f"credential in URL query parameter '{key}'", mask(val)))
    return results


_USERINFO_RE = re.compile(r"(?P<scheme>[A-Za-z][A-Za-z0-9+.\-]*://)(?P<userinfo>[^/@\s]+)@")
_QUERY_SECRET_RE = re.compile(
    r"(?P<k>[?&](?:" + "|".join(re.escape(k) for k in sorted(SECRET_QUERY_PARAMS)) + r")=)(?P<v>[^&#\s]+)",
    re.IGNORECASE,
)


def redact(text: str, limit: int = 120) -> str:
    """Make a configuration value safe to print: mask secrets and URL credentials, truncate."""
    if text is None:
        return ""
    text = str(text)
    for pattern in PATTERNS:
        text = pattern.regex.sub(lambda m, p=pattern: mask(m.group(0), p.prefix_len), text)
    text = _USERINFO_RE.sub(lambda m: m.group("scheme") + "***@", text)
    text = _QUERY_SECRET_RE.sub(lambda m: m.group("k") + "***", text)
    # Visible escapes for control and invisible characters.
    out = []
    for ch in text:
        code = ord(ch)
        if code < 0x20 or 0x7F <= code < 0xA0 or ch in _INVISIBLE_SET or 0xE0000 <= code <= 0xE007F:
            out.append(f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}")
        else:
            out.append(ch)
    text = "".join(out)
    if len(text) > limit:
        text = text[: limit - 3] + "..."
    return text


# Invisible and bidirectional characters (see APL013).
INVISIBLE_RANGES = [
    (0x00AD, 0x00AD),  # soft hyphen
    (0x061C, 0x061C),  # Arabic letter mark
    (0x180E, 0x180E),  # Mongolian vowel separator
    (0x200B, 0x200F),  # zero-width space/joiners, LRM, RLM
    (0x202A, 0x202E),  # bidi embeddings and overrides
    (0x2060, 0x2064),  # word joiner, invisible operators
    (0x2066, 0x2069),  # bidi isolates
    (0xFEFF, 0xFEFF),  # zero-width no-break space
    (0xE0000, 0xE007F),  # tag characters
    (0xE0100, 0xE01EF),  # variation selectors supplement
]
_INVISIBLE_SET = {chr(c) for lo, hi in INVISIBLE_RANGES if hi <= 0xFFFF for c in range(lo, hi + 1)}


def is_invisible(ch: str) -> bool:
    code = ord(ch)
    return any(lo <= code <= hi for lo, hi in INVISIBLE_RANGES)
