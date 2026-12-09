"""Compare models on the same sample logs, with repeated runs to measure consistency.

Run from the log-analyzer folder:   python -m analyzer.compare
Settings in .env:
COMPARE_MODELS=gemini-2.5-flash,gemini-3.5-flash-lite   (use model names that exist for your API key)
COMPARE_RUNS=5     how many times each log is analyzed per model
COMPARE_DELAY=3    seconds between API calls (rate limits)
COMPARE_FACTS=1    1: give the model code-computed facts (as the app does), 0: the original prompt only
"""
import json
import os
import time
from pathlib import Path

from dotenv import load_dotenv

from analyzer.metrics import consistency, matched_severities, score
from analyzer.pipeline import triage
from analyzer.redact import redact

load_dotenv()

SUM_KEYS = ("found", "total", "false_alarms", "ungrounded", "n_findings")
RETRY_WAITS = (20, 60, 120)  # seconds; on top of the client's own short retries
_TRANSIENT = ("503", "429", "UNAVAILABLE", "RESOURCE_EXHAUSTED", "overloaded", "high demand")


def is_transient(exc: Exception) -> bool:
    """Server overload or rate limit: worth waiting and trying again."""
    return any(marker in str(exc) for marker in _TRANSIENT)


def with_retries(call, waits=RETRY_WAITS, sleep=time.sleep):
    """Run call(); on a transient error wait and try again, so that a busy API does not
    count as a model failure. Other errors are raised at once."""
    for wait in (*waits, None):
        try:
            return call()
        except Exception as exc:
            if wait is None or not is_transient(exc):
                raise
            print(f"  transient error ({type(exc).__name__}), retrying in {wait}s")
            sleep(wait)


def run_model(
    llm, model: str, logs: dict, expected: dict, runs: int, delay: float, use_facts: bool = True
) -> dict:
    agg = {k: 0 for k in SUM_KEYS}
    agg.update(errors=0, calls=0, secs=[], found_per_run=[0] * runs,
               phrases=0, found_every_run=0, severity_checked=0, severity_stable=0, unstable={})
    for name, exp in expected.items():
        per_run = []
        for i in range(runs):
            start = time.time()
            agg["calls"] += 1
            try:
                text = logs[name]
                result = with_retries(lambda text=text: triage(text, llm, use_facts=use_facts)).analysis
                s = score(result, logs[name], exp)
                for k in SUM_KEYS:
                    agg[k] += s[k]
                agg["found_per_run"][i] += s["found"]
                per_run.append(matched_severities(result, exp))
            except Exception as exc:  # rate limit, invalid output, network
                agg["errors"] += 1
                per_run.append({phrase: None for phrase in exp.get("must_find", [])})  # counts as a miss
                print(f"{model} / {name} / run {i + 1}: {type(exc).__name__}: {exc}")
            agg["secs"].append(time.time() - start)
            print(f"{model} / {name} / run {i + 1} done")
            time.sleep(delay)
        c = consistency(per_run)
        agg["phrases"] += len(exp.get("must_find", []))
        for k in ("found_every_run", "severity_checked", "severity_stable"):
            agg[k] += c[k]
        for phrase, sevs in c["unstable"].items():
            agg["unstable"][f"{name}: {phrase}"] = sevs
    return agg


def report(rows: list, n_logs: int, runs: int, use_facts: bool = True) -> str:
    lines = [
        "# Model comparison",
        "",
        f"{n_logs} sample logs, {runs} runs per log and model, temperature 0, logs redacted before sending, "
        + ("code-computed facts given to the model." if use_facts else "no facts (original prompt only)."),
        "",
        "| Model | Key events found per run (mean, min-max) | Found in every run | Same severity in every run "
        "| False alarms | Ungrounded findings | Errors | Mean time per call (s) |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for model, a in rows:
        fpr = a["found_per_run"]
        total = a["phrases"]
        mean_time = sum(a["secs"]) / len(a["secs"]) if a["secs"] else 0
        lines.append(
            f"| {model} | {sum(fpr) / len(fpr):.1f}/{total} ({min(fpr)}-{max(fpr)}) | "
            f"{a['found_every_run']}/{total} | {a['severity_stable']}/{a['severity_checked']} | "
            f"{a['false_alarms']} | {a['ungrounded']} of {a['n_findings']} | {a['errors']} of {a['calls']} | "
            f"{mean_time:.1f} |"
        )
    lines += [
        "",
        "Key events found: expected phrases that appear in at least one finding's quoted line.",
        "Found in every run: expected phrases matched in all runs of that log "
        "(a failed call counts as a miss).",
        "Same severity in every run: of the phrases matched in at least two runs, "
        "how many always got the same severity.",
        "False alarms: High or Critical findings that quote a line which is routine and harmless "
        "(summed over all runs).",
        "Ungrounded: findings whose quote is not (most of) a real log line "
        "(possible hallucination), summed over all runs.",
        "Small synthetic sample: indicative only, not statistically significant.",
    ]
    for model, a in rows:
        if a["unstable"]:
            lines += ["", f"Severity changed between runs ({model}):", ""]
            lines += [f"- {key}: {', '.join(sevs)}" for key, sevs in a["unstable"].items()]
    return "\n".join(lines) + "\n"


def main() -> None:
    from langchain_google_genai import ChatGoogleGenerativeAI

    models = [m.strip() for m in os.getenv("COMPARE_MODELS", "gemini-2.5-flash").split(",") if m.strip()]
    runs = max(1, int(os.getenv("COMPARE_RUNS", "5")))
    delay = float(os.getenv("COMPARE_DELAY", "3"))
    use_facts = os.getenv("COMPARE_FACTS", "1") != "0"
    expected = json.loads(Path("data/expected.json").read_text(encoding="utf-8"))
    logs = {name: redact(Path("sample_logs", name).read_text(encoding="utf-8"))[0] for name in expected}

    rows = []
    for model in models:
        llm = ChatGoogleGenerativeAI(model=model, google_api_key=os.getenv("GOOGLE_API_KEY"), temperature=0)
        rows.append((model, run_model(llm, model, logs, expected, runs, delay, use_facts)))

    text = report(rows, len(expected), runs, use_facts)
    Path("results").mkdir(exist_ok=True)
    name = "model_comparison.md" if use_facts else "model_comparison_no_facts.md"
    Path("results", name).write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
