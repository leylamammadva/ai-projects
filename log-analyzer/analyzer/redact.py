"""Pseudonymize sensitive values in log text BEFORE it is sent to a third-party LLM API.

- Secrets become SECRET_n: private key blocks, JWTs, well-known API key formats (AWS, GitHub,
  Google, Slack), Bearer/Basic credentials, values of password/token/api_key style fields
  and passwords in URLs. The field name is kept (password=SECRET_1), so the model can still
  report that a credential appears in the log.
- IPv4 and IPv6 addresses become PRIVATE_IP_n (private, loopback, link-local) or PUBLIC_IP_n.
  The same address always gets the same token, so the model can still see repeated attempts
  and tell internal from external sources.
- E-mail addresses become EMAIL_n.
Secrets are never restored for display: there is no reason to show them on screen.
Limitation: usernames, hostnames and secrets in unknown formats are NOT detected.
"""
import ipaddress
import re

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# Candidate IPv6: hex groups with at least two colons. Every candidate is validated with
# ipaddress, so timestamps (08:23:11) and MAC addresses are rejected.
IPV6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:\.\d{1,3}){0,3}(?![\w:])")
# The lookahead skips "SECRET_1@host", left behind when a password in a URL is redacted.
EMAIL = re.compile(r"\b(?!(?:PRIVATE_IP|PUBLIC_IP|EMAIL|SECRET)_\d+@)[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

# Tokens restored for display. SECRET_n is deliberately not in this list.
TOKEN = re.compile(r"\b(?:PRIVATE_IP|PUBLIC_IP|EMAIL)_\d+\b")
ANY_TOKEN = re.compile(r"(?:PRIVATE_IP|PUBLIC_IP|EMAIL|SECRET)_\d+")

# Secrets that are recognizable by their own format: the whole match is replaced.
SECRET_FORMATS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"),  # JWT
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),  # AWS access key id
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),  # GitHub token
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}"),  # Google API key
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),  # Slack token
]
# Secrets recognizable by their context: only the "value" group is replaced.
SECRET_CONTEXTS = [
    # Authorization: Bearer <token> / Basic <base64>
    re.compile(r"\b(?:Bearer|Basic)\s+(?P<value>[A-Za-z0-9._~+/=-]{8,})", re.I),
    # password=..., "api_key": "...", token: ...  ("pwd" is left out: sudo logs use PWD=/dir)
    re.compile(
        r"\b(?:password|passwd|secret|client[_-]?secret|api[_-]?key|access[_-]?key|"
        r"access[_-]?token|auth[_-]?token|refresh[_-]?token|token)\b[\"']?\s*[=:]\s*[\"']?"
        r"(?P<value>[^\s\"'&,;]+)",
        re.I,
    ),
    # scheme://user:password@host
    re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:(?P<value>[^\s@/]+)@", re.I),
]

_INTERNAL = [
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
        "::1/128", "fc00::/7", "fe80::/10",
    )
]


def _is_internal(ip) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return any(ip in net for net in _INTERNAL)


def redact(text: str) -> tuple[str, dict]:
    """Return (redacted_text, mapping token -> original value)."""
    mapping: dict[str, str] = {}
    seen: dict[str, str] = {}
    counters = {"PRIVATE_IP": 0, "PUBLIC_IP": 0, "EMAIL": 0, "SECRET": 0}

    def token_for(value: str, kind: str) -> str:
        if ANY_TOKEN.fullmatch(value):
            return value  # already replaced by an earlier pattern
        if value in seen:
            return seen[value]
        counters[kind] += 1
        token = f"{kind}_{counters[kind]}"
        seen[value] = token
        mapping[token] = value
        return token

    def secret_value_sub(match: re.Match) -> str:
        start, end = match.span("value")
        offset = match.start()
        whole = match.group(0)
        return whole[: start - offset] + token_for(match.group("value"), "SECRET") + whole[end - offset:]

    def ip_sub(match: re.Match) -> str:
        value = match.group(0)
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return value  # not an address: 999.1.1.1, a timestamp, a MAC address
        return token_for(value, "PRIVATE_IP" if _is_internal(ip) else "PUBLIC_IP")

    # Secrets first, so a password inside a URL is not mistaken for part of an e-mail address.
    for pattern in SECRET_FORMATS:
        text = pattern.sub(lambda m: token_for(m.group(0), "SECRET"), text)
    for pattern in SECRET_CONTEXTS:
        text = pattern.sub(secret_value_sub, text)
    text = EMAIL.sub(lambda m: token_for(m.group(0), "EMAIL"), text)
    text = IPV6.sub(ip_sub, text)  # before IPv4, so ::ffff:1.2.3.4 is replaced as a whole
    text = IPV4.sub(ip_sub, text)
    return text, mapping


def restore(text: str, mapping: dict) -> str:
    """Put the original IPs and e-mails back (used locally, only for display). Secrets stay hidden."""
    return TOKEN.sub(lambda m: mapping.get(m.group(0), m.group(0)), text)
