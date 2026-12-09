import pytest
from langchain_core.runnables import RunnableLambda

from analyzer.analysis import Analysis, Finding
from analyzer.compare import report, run_model, with_retries


class SequenceLLM:
    """Fake model that returns the given results one after another; an Exception is raised."""

    def __init__(self, results):
        self.results = list(results)

    def with_structured_output(self, schema):
        def run(_prompt):
            r = self.results.pop(0)
            if isinstance(r, Exception):
                raise r
            return r

        return RunnableLambda(run)


def result(severity):
    f = Finding(line="ERROR disk full", severity=severity, category="availability", explanation="e", recommendation="r")
    return Analysis(summary="s", findings=[f])


LOGS = {"a.log": "INFO start\nERROR disk full"}
EXPECTED = {"a.log": {"must_find": ["disk full"], "must_not_flag": []}}


def test_run_model_measures_consistency_and_counts_errors_as_misses():
    llm = SequenceLLM([result("High"), result("Medium"), RuntimeError("quota")])
    agg = run_model(llm, "fake", LOGS, EXPECTED, runs=3, delay=0)
    assert agg["found_per_run"] == [1, 1, 0]
    assert agg["errors"] == 1 and agg["calls"] == 3
    assert agg["found_every_run"] == 0  # the failed run is a miss
    assert (agg["severity_checked"], agg["severity_stable"]) == (1, 0)
    assert agg["unstable"] == {"a.log: disk full": ["High", "Medium"]}

    text = report([("fake", agg)], n_logs=1, runs=3)
    assert "| fake | 0.7/1 (0-1) | 0/1 | 0/1 | 0 | 0 of 2 | 1 of 3 |" in text
    assert "- a.log: disk full: High, Medium" in text


def test_transient_errors_are_retried_and_others_are_not():
    calls = []

    def flaky():
        calls.append(1)
        if len(calls) < 3:
            raise RuntimeError("503 UNAVAILABLE: high demand")
        return "ok"

    waits = []
    assert with_retries(flaky, waits=(1, 2, 3), sleep=waits.append) == "ok"
    assert waits == [1, 2]

    def broken():
        raise ValueError("invalid output")

    with pytest.raises(ValueError):
        with_retries(broken, waits=(1,), sleep=waits.append)
    assert waits == [1, 2]  # no wait for a non-transient error
