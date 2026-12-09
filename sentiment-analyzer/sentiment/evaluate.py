"""Evaluate the classifier on the labelled set in data/eval_set.jsonl.

Run from the sentiment-analyzer folder:   python -m sentiment.evaluate
MODEL_NAME (default gemini-2.5-flash) and GOOGLE_API_KEY come from .env.
"""
import json
import os
import time
from collections import Counter, defaultdict
from pathlib import Path

from dotenv import load_dotenv

from sentiment.core import Sentiment, analyze, is_verbatim

LABELS = ["Positive", "Negative", "Neutral", "Mixed"]
RETRY_WAITS = (20, 60, 120)
_TRANSIENT = ("503", "429", "UNAVAILABLE", "RESOURCE_EXHAUSTED", "high demand")


def load(path: str = "data/eval_set.jsonl") -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


def summarize(rows: list[dict], predictions: list[Sentiment | None]) -> dict:
    """rows: the labelled examples; predictions: the model output per row, None if the call failed."""
    by_cat: dict[str, list[bool]] = defaultdict(list)
    confusion: Counter = Counter()
    evidence_total = evidence_ok = errors = 0
    for row, pred in zip(rows, predictions, strict=True):
        if pred is None:
            errors += 1
            by_cat[row["category"]].append(False)
            continue
        by_cat[row["category"]].append(pred.sentiment == row["label"])
        confusion[(row["label"], pred.sentiment)] += 1
        evidence_total += len(pred.evidence)
        evidence_ok += sum(is_verbatim(e, row["text"]) for e in pred.evidence)
    correct = sum(sum(v) for v in by_cat.values())
    return {
        "n": len(rows),
        "correct": correct,
        "errors": errors,
        "by_category": {c: (sum(v), len(v)) for c, v in sorted(by_cat.items())},
        "confusion": confusion,
        "evidence": (evidence_ok, evidence_total),
    }


def report(s: dict, model: str) -> str:
    ok, total = s["evidence"]
    lines = [
        "# Sentiment evaluation",
        "",
        f"Model `{model}`, {s['n']} hand-written synthetic examples, one run each, {s['errors']} failed calls.",
        "",
        f"**Accuracy: {s['correct']}/{s['n']} ({s['correct'] / s['n']:.0%})**. "
        f"Evidence phrases found verbatim in the text: {ok}/{total}.",
        "",
        "| Category | Correct |",
        "|---|---|",
        *[f"| {c} | {k}/{n} |" for c, (k, n) in s["by_category"].items()],
        "",
        "Confusion matrix (rows: expected, columns: predicted):",
        "",
        "| | " + " | ".join(LABELS) + " |",
        "|---|" + "---|" * len(LABELS),
        *[f"| **{e}** | " + " | ".join(str(s["confusion"][(e, p)]) for p in LABELS) + " |" for e in LABELS],
        "",
    ]
    return "\n".join(lines)


def _with_retries(call):
    for wait in (*RETRY_WAITS, None):
        try:
            return call()
        except Exception as exc:
            if wait is None or not any(m in str(exc) for m in _TRANSIENT):
                raise
            time.sleep(wait)


def main() -> None:
    from langchain_google_genai import ChatGoogleGenerativeAI

    load_dotenv()
    model = os.getenv("MODEL_NAME", "gemini-2.5-flash")
    llm = ChatGoogleGenerativeAI(model=model, google_api_key=os.getenv("GOOGLE_API_KEY"), temperature=0)
    rows = load()
    predictions = []
    for i, row in enumerate(rows, 1):
        try:
            text = row["text"]
            predictions.append(_with_retries(lambda text=text: analyze(text, llm)))
        except Exception as exc:
            print(f"{i}: {type(exc).__name__}: {exc}")
            predictions.append(None)
        pred = predictions[-1]
        mark = "ok " if pred and pred.sentiment == row["label"] else "XX "
        got = pred.sentiment if pred else "-"
        print(f"{mark}{row['category']:9} expected {row['label']:8} got {got:8} {row['text'][:60]}")
        time.sleep(2)
    text = report(summarize(rows, predictions), model)
    Path("results").mkdir(exist_ok=True)
    Path("results/evaluation.md").write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
