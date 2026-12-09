"""Deterministic facts computed by code from the whole (redacted) log.

Counts, sources, users and time ranges are exactly what LLMs get wrong most often, and in a
large log they may be spread over several parts. Computing them here makes them reliable:
they are shown to the analyst as they are and given to the model as context.

Values such as user names come from the log, so they are attacker-controlled: they are
shortened and must still be treated as untrusted data.
"""
import re
from collections import Counter
from dataclasses import dataclass, field

MAX_VALUE = 40  # longest log-derived value copied into the facts
MAX_ITEMS = 10  # most sources / changes listed per section

_TIMESTAMPS = [
    re.compile(r"^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})"),  # 2024-01-15 08:23:11
    re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})"),  # Jan 16 02:11:03 (syslog)
    re.compile(r"\[(\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2})[^\]]*\]"),  # [16/Jan/2024:10:02:11 +0000]
]
_LEVEL = re.compile(r"\b(DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|CRITICAL|FATAL|ALERT|EMERG)\b")
_FAILED = re.compile(
    r"(?:Failed (?:password|publickey) for (?:invalid user )?|Invalid user )(?P<user>\S+) from (?P<src>\S+)"
)
_ACCEPTED = re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<src>\S+)")
_ACCOUNT = re.compile(r"COMMAND=(?P<cmd>\S*\b(?:useradd|adduser|usermod|userdel|passwd|chpasswd|visudo)\b.*)$")
_HTTP = re.compile(
    r'^(?P<src>\S+) \S+ \S+ \[[^\]]+\] "(?P<method>[A-Z]+) (?P<path>.*?) HTTP/[\d.]+" (?P<status>\d{3}) (?P<size>\d+|-)'
)
_SUSPICIOUS_HTTP = {
    "SQL injection": re.compile(r"union\s+select|'\s*or\s*'|\bor\s+1\s*=\s*1|%27|sleep\(|--\s*$", re.I),
    "path traversal": re.compile(r"\.\./|%2e%2e", re.I),
    "sensitive path": re.compile(
        r"/\.env|/\.git|wp-login|wp-admin|phpmyadmin|/admin\b|/etc/passwd|/server-status", re.I
    ),
    "script injection": re.compile(r"<script|%3cscript|javascript:", re.I),
}


def _short(value: str) -> str:
    value = re.sub(r"[<>]", "", value)  # no tags: the value cannot open or close a data block
    return value if len(value) <= MAX_VALUE else value[: MAX_VALUE - 3] + "..."


def _timestamp(line: str) -> str | None:
    for pattern in _TIMESTAMPS:
        m = pattern.search(line)
        if m:
            return m.group(1)
    return None


@dataclass
class _Source:
    failures: int = 0
    users: Counter = field(default_factory=Counter)
    first: str | None = None
    last: str | None = None
    success_after: list = field(default_factory=list)  # (user, timestamp)


@dataclass
class _Client:
    requests: int = 0
    statuses: Counter = field(default_factory=Counter)
    suspicious: Counter = field(default_factory=Counter)
    suspicious_ok: int = 0  # suspicious requests answered with 2xx


@dataclass
class Facts:
    lines: int = 0
    levels: Counter = field(default_factory=Counter)
    failed_logins: dict = field(default_factory=dict)  # source -> _Source
    accepted_logins: list = field(default_factory=list)  # (user, source, timestamp)
    http_clients: dict = field(default_factory=dict)  # source -> _Client
    account_changes: list = field(default_factory=list)  # (command, timestamp)

    def is_empty(self) -> bool:
        return not (self.failed_logins or self.accepted_logins or self.http_clients or self.account_changes)


def extract_facts(text: str) -> Facts:
    facts = Facts()
    for line in text.splitlines():
        if not line.strip():
            continue
        facts.lines += 1
        ts = _timestamp(line)
        if level := _LEVEL.search(line):
            facts.levels[level.group(1).replace("WARNING", "WARN")] += 1

        if m := _FAILED.search(line):
            src = facts.failed_logins.setdefault(m["src"], _Source())
            src.failures += 1
            src.users[_short(m["user"])] += 1
            src.first = src.first or ts
            src.last = ts or src.last
        elif m := _ACCEPTED.search(line):
            user, source = _short(m["user"]), m["src"]
            facts.accepted_logins.append((user, source, ts))
            if source in facts.failed_logins:
                facts.failed_logins[source].success_after.append((user, ts))

        if m := _ACCOUNT.search(line):
            facts.account_changes.append((_short(m["cmd"]), ts))

        if m := _HTTP.search(line):
            client = facts.http_clients.setdefault(m["src"], _Client())
            client.requests += 1
            status = m["status"]
            client.statuses[f"{status[0]}xx"] += 1
            kinds = [kind for kind, pattern in _SUSPICIOUS_HTTP.items() if pattern.search(m["path"])]
            for kind in kinds:
                client.suspicious[kind] += 1
            if kinds and status.startswith("2"):
                client.suspicious_ok += 1
    return facts


def _range(first: str | None, last: str | None) -> str:
    if first and last and first != last:
        return f" from {first} to {last}"
    return f" at {first}" if first else ""


def format_facts(facts: Facts) -> str:
    """Compact, model-readable text. Returns "" when nothing was recognized."""
    if facts.is_empty() and not facts.levels:
        return ""
    out = [f"Lines in the full log: {facts.lines}"]
    if facts.levels:
        out.append("Log levels: " + ", ".join(f"{lvl} {n}" for lvl, n in facts.levels.most_common()))

    if facts.failed_logins:
        out.append("Failed logins by source:")
        top = sorted(facts.failed_logins.items(), key=lambda kv: -kv[1].failures)[:MAX_ITEMS]
        for source, s in top:
            users = ", ".join(f"{u} ({n})" for u, n in s.users.most_common(5))
            line = f"- {source}: {s.failures} failed{_range(s.first, s.last)}; users tried: {users}"
            if s.success_after:
                line += "; then successful login as " + ", ".join(
                    f"{u}{' at ' + t if t else ''}" for u, t in s.success_after[:3]
                )
            out.append(line)
        if len(facts.failed_logins) > MAX_ITEMS:
            out.append(f"- ... and {len(facts.failed_logins) - MAX_ITEMS} more sources")

    if facts.accepted_logins:
        out.append(f"Successful logins: {len(facts.accepted_logins)}")
        for user, source, ts in facts.accepted_logins[:MAX_ITEMS]:
            out.append(f"- {user} from {source}{' at ' + ts if ts else ''}")

    if facts.account_changes:
        out.append("Account changes:")
        for cmd, ts in facts.account_changes[:MAX_ITEMS]:
            out.append(f"- {cmd}{' at ' + ts if ts else ''}")

    if facts.http_clients:
        out.append("HTTP clients:")
        top = sorted(facts.http_clients.items(), key=lambda kv: (-sum(kv[1].suspicious.values()), -kv[1].requests))
        for source, c in top[:MAX_ITEMS]:
            statuses = ", ".join(f"{k} {n}" for k, n in sorted(c.statuses.items()))
            line = f"- {source}: {c.requests} requests ({statuses})"
            if c.suspicious:
                kinds = ", ".join(f"{k} {n}" for k, n in c.suspicious.most_common())
                line += f"; suspicious: {kinds}; suspicious requests answered 2xx: {c.suspicious_ok}"
            out.append(line)
    return "\n".join(out)
