"""The full triage of one redacted log: facts, condensing, splitting, analysis, merging.

The app and the evaluation script both use this, so what is evaluated is what users get.
"""
from dataclasses import dataclass

from analyzer.analysis import Analysis, analyze, merge
from analyzer.condense import condense, split_into_parts
from analyzer.facts import extract_facts, format_facts
from analyzer.safety import MAX_CHARS, MAX_PARTS


@dataclass
class Triage:
    analysis: Analysis
    facts: str  # "" when no facts were recognized or facts were switched off
    sent_parts: list[str]  # the log text of every call, as sent
    parts_skipped: int  # parts not analyzed because of MAX_PARTS
    lines_omitted: int  # repeated lines collapsed by condense()


def triage(redacted_text: str, llm, use_facts: bool = True,
           max_chars: int = MAX_CHARS, max_parts: int = MAX_PARTS) -> Triage:
    facts = format_facts(extract_facts(redacted_text)) if use_facts else ""
    condensed, omitted = condense(redacted_text)
    parts = split_into_parts(condensed, max(1_000, max_chars - len(facts))) or [""]
    sent, skipped = parts[:max_parts], max(0, len(parts) - max_parts)
    results = [analyze(part, llm, facts or None) for part in sent]
    return Triage(merge(results), facts, sent, skipped, omitted)
