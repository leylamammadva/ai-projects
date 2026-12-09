"""Scoring of one model run against hand-written expectations (pure functions, easy to test)."""
from analyzer.analysis import SEVERITY_ORDER, Analysis, is_grounded

HIGH = {"Critical", "High"}


def score(analysis: Analysis, log_text: str, expected: dict) -> dict:
    lines = [f.line.lower() for f in analysis.findings]
    must_find = expected.get("must_find", [])
    found = sum(any(p.lower() in line for line in lines) for p in must_find)

    benign = [p.lower() for p in expected.get("must_not_flag", [])]
    false_alarms = sum(
        1 for f in analysis.findings
        if f.severity in HIGH and any(p in f.line.lower() for p in benign)
    )
    ungrounded = sum(1 for f in analysis.findings if not is_grounded(f.line, log_text))
    return {
        "found": found,
        "total": len(must_find),
        "false_alarms": false_alarms,
        "ungrounded": ungrounded,
        "n_findings": len(analysis.findings),
    }


def matched_severities(analysis: Analysis, expected: dict) -> dict:
    """For each expected phrase: the severity of the finding that quotes it, or None if missed.
    If several findings quote it, the most severe one counts."""
    result = {}
    for phrase in expected.get("must_find", []):
        sevs = [f.severity for f in analysis.findings if phrase.lower() in f.line.lower()]
        result[phrase] = min(sevs, key=SEVERITY_ORDER.get) if sevs else None
    return result


def consistency(runs: list[dict]) -> dict:
    """Compare repeated runs on the same log. Each run is the output of matched_severities.

    found_every_run: phrases found in every run.
    severity_checked: phrases found in at least two runs (only these can be compared).
    severity_stable: of those, phrases that got the same severity every time they were found.
    unstable: phrase -> the different severities it received, most severe first.
    """
    phrases = list(runs[0]) if runs else []
    out = {"phrases": len(phrases), "found_every_run": 0, "severity_checked": 0, "severity_stable": 0, "unstable": {}}
    for phrase in phrases:
        sevs = [run[phrase] for run in runs if run[phrase] is not None]
        if len(sevs) == len(runs):
            out["found_every_run"] += 1
        if len(sevs) >= 2:
            out["severity_checked"] += 1
            if len(set(sevs)) == 1:
                out["severity_stable"] += 1
            else:
                out["unstable"][phrase] = sorted(set(sevs), key=SEVERITY_ORDER.get)
    return out
