"""Export an analysis as a Markdown report or JSON, for hand-over or ticketing.

The export is built from the displayed values: IPs and e-mails restored, secrets still hidden.
"""
import json
from collections.abc import Callable
from datetime import UTC, datetime

from analyzer.analysis import SEVERITY_ORDER, Analysis, is_grounded


def _rows(analysis: Analysis, sent_text: str, show: Callable[[str], str]) -> list[dict]:
    findings = sorted(analysis.findings, key=lambda f: SEVERITY_ORDER[f.severity])
    return [
        {
            "severity": f.severity,
            "category": f.category,
            "line": show(f.line),
            "evidence_verified": is_grounded(f.line, sent_text),
            "explanation": show(f.explanation),
            "recommendation": show(f.recommendation),
        }
        for f in findings
    ]


def to_json(analysis: Analysis, sent_text: str, show: Callable[[str], str], meta: dict, facts: str = "") -> str:
    data = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        **meta,
        "summary": show(analysis.summary),
        "facts": show(facts).splitlines(),
        "findings": _rows(analysis, sent_text, show),
    }
    return json.dumps(data, indent=2, ensure_ascii=False)


def to_markdown(
    analysis: Analysis, sent_text: str, show: Callable[[str], str], meta: dict, facts: str = ""
) -> str:
    rows = _rows(analysis, sent_text, show)
    counts = {s: sum(r["severity"] == s for r in rows) for s in SEVERITY_ORDER}
    lines = [
        "# LogSentinel triage report",
        "",
        f"- Generated: {datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')}",
        *[f"- {key.replace('_', ' ').capitalize()}: {value}" for key, value in meta.items()],
        "- Findings: " + ", ".join(f"{n} {s}" for s, n in counts.items() if n) if rows else "- Findings: none",
        "",
        "> AI-assisted first pass. Verify every finding against the source log before acting on it.",
        "",
        "## Summary",
        "",
        show(analysis.summary),
    ]
    if facts:
        lines += ["", "## Facts computed by code", "", "```", show(facts), "```"]
    for i, r in enumerate(rows, 1):
        lines += [
            "",
            f"## {i}. [{r['severity']}] {r['category']}",
            "",
            "```",
            r["line"],
            "```",
            "",
        ]
        if not r["evidence_verified"]:
            lines += ["**Warning:** this quoted line was not found in the log. The finding may be invented.", ""]
        lines += [r["explanation"], "", f"**Recommendation:** {r['recommendation']}"]
    return "\n".join(lines) + "\n"
