from langchain_core.runnables import RunnableLambda

from analyzer.analysis import Analysis, Finding, merge
from analyzer.pipeline import triage


class RecordingLLM:
    def __init__(self):
        self.prompts = []

    def with_structured_output(self, schema):
        def run(prompt_value):
            text = prompt_value.to_string()
            self.prompts.append(text)
            log = text.split("<log>\n", 1)[1].split("\n</log>", 1)[0]
            first = log.splitlines()[0]
            return Analysis(summary=f"part starting {first[:12]}", findings=[
                Finding(line=first, severity="Medium", category="other", explanation="e", recommendation="r"),
            ])

        return RunnableLambda(run)


SSH_LINE = "Jan 16 02:11:{s:02d} srv01 sshd[{s}]: Failed password for user{s} from PUBLIC_IP_1 port 22 ssh2"


def test_small_log_is_one_call_with_facts_and_the_old_rules():
    llm = RecordingLLM()
    t = triage("\n".join(SSH_LINE.format(s=s) for s in range(3)), llm)
    assert len(llm.prompts) == 1 and t.parts_skipped == 0
    assert "<facts>\n" in llm.prompts[0] and "3 failed from Jan 16 02:11:00 to Jan 16 02:11:02" in llm.prompts[0]
    assert "Only report events that are present in the log" in llm.prompts[0]


def test_without_facts_the_original_prompt_is_used():
    llm = RecordingLLM()
    t = triage("ERROR x", llm, use_facts=False)
    assert t.facts == "" and "<facts>" not in llm.prompts[0]


def test_large_log_is_split_and_limited_to_max_parts():
    # Lines that differ only in numbers would be condensed, so make every line a different word.
    words = ["".join(chr(97 + int(d)) for d in str(i)) for i in range(200)]
    log = "\n".join(f"ERROR unique event {w} " + "z" * 80 for w in words)
    llm = RecordingLLM()
    t = triage(log, llm, use_facts=False, max_chars=2_000, max_parts=3)
    assert len(llm.prompts) == 3 and len(t.sent_parts) == 3 and t.parts_skipped > 0
    assert t.analysis.summary.startswith("The log was analyzed in 3 parts.")
    assert len(t.analysis.findings) == 3


def test_merge_keeps_one_finding_per_line_with_the_highest_severity():
    def a(sev, line="ERROR x"):
        return Analysis(summary="s", findings=[
            Finding(line=line, severity=sev, category="other", explanation="e", recommendation="r"),
        ])

    merged = merge([a("Low"), a("High"), a("Medium", "ERROR y")])
    assert sorted((f.line, f.severity) for f in merged.findings) == [("ERROR x", "High"), ("ERROR y", "Medium")]
