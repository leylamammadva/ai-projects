import json

from analyzer.analysis import Analysis, Finding
from analyzer.export import to_json, to_markdown
from analyzer.redact import redact, restore

LOG = "Failed password for root from 203.0.113.9 password=Hunter2!\nINFO ok"


def make():
    sent, mapping = redact(LOG)
    analysis = Analysis(
        summary="Brute force from PUBLIC_IP_1.",
        findings=[
            Finding(line="INFO invented line", severity="Low", category="other",
                    explanation="x", recommendation="y"),
            Finding(line="Failed password for root from PUBLIC_IP_1 password=SECRET_1", severity="High",
                    category="security", explanation="Leaked SECRET_1 from PUBLIC_IP_1.", recommendation="Block it."),
        ],
    )
    return analysis, sent, (lambda t: restore(t, mapping))


def test_json_export_is_sorted_restored_and_marks_unverified_evidence():
    analysis, sent, show = make()
    data = json.loads(to_json(analysis, sent, show, {"source_file": "auth.log"}))
    assert data["source_file"] == "auth.log"
    assert [f["severity"] for f in data["findings"]] == ["High", "Low"]
    assert data["findings"][0]["line"] == "Failed password for root from 203.0.113.9 password=SECRET_1"
    assert data["findings"][0]["evidence_verified"] is True
    assert data["findings"][1]["evidence_verified"] is False


def test_markdown_export_never_contains_the_secret():
    analysis, sent, show = make()
    md = to_markdown(analysis, sent, show, {"source_file": "auth.log"})
    assert "Hunter2!" not in md
    assert "203.0.113.9" in md and "1 High, 1 Low" in md
    assert "## 1. [High] security" in md and "may be invented" in md


def test_facts_are_exported_with_restored_ips():
    analysis, sent, show = make()
    md = to_markdown(analysis, sent, show, {}, facts="- PUBLIC_IP_1: 1 failed")
    assert "## Facts computed by code" in md and "- 203.0.113.9: 1 failed" in md
    data = json.loads(to_json(analysis, sent, show, {}, facts="- PUBLIC_IP_1: 1 failed"))
    assert data["facts"] == ["- 203.0.113.9: 1 failed"]
