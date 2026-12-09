from sentiment.core import Sentiment
from sentiment.evaluate import load, report, summarize


def pred(label, evidence=("love it",)):
    return Sentiment(sentiment=label, emotions=[], evidence=list(evidence), reasoning="r")


ROWS = [
    {"category": "plain", "label": "Positive", "text": "I love it"},
    {"category": "sarcasm", "label": "Negative", "text": "Oh great, it broke"},
    {"category": "sarcasm", "label": "Negative", "text": "Just perfect, cancelled again"},
]


def test_summary_counts_accuracy_categories_confusion_and_evidence():
    s = summarize(ROWS, [pred("Positive"), pred("Positive", ["Oh great"]), None])
    assert (s["correct"], s["errors"]) == (1, 1)
    assert s["by_category"] == {"plain": (1, 1), "sarcasm": (0, 2)}
    assert s["confusion"][("Negative", "Positive")] == 1
    assert s["evidence"] == (2, 2)


def test_invented_evidence_is_counted():
    s = summarize(ROWS[:1], [pred("Positive", ["love it", "best ever"])])
    assert s["evidence"] == (1, 2)


def test_report_contains_accuracy_and_matrix():
    text = report(summarize(ROWS, [pred("Positive"), pred("Negative"), pred("Negative")]), "m")
    assert "**Accuracy: 3/3 (100%)**" in text and "| **Mixed** | 0 | 0 | 0 | 0 |" in text


def test_eval_set_is_well_formed():
    rows = load()
    assert len(rows) >= 40
    assert {r["label"] for r in rows} == {"Positive", "Negative", "Neutral", "Mixed"}
    assert all(r["text"].strip() and r["category"] for r in rows)
