# Sentiment evaluation

Model `gemini-2.5-flash`, 40 hand-written synthetic examples, one run each, 0 failed calls.

**Accuracy: 40/40 (100%)**. Evidence phrases found verbatim in the text: 72/72.

| Category | Correct |
|---|---|
| injection | 4/4 |
| mixed | 7/7 |
| negation | 7/7 |
| plain | 15/15 |
| sarcasm | 7/7 |

Confusion matrix (rows: expected, columns: predicted):

| | Positive | Negative | Neutral | Mixed |
|---|---|---|---|---|
| **Positive** | 9 | 0 | 0 | 0 |
| **Negative** | 0 | 17 | 0 | 0 |
| **Neutral** | 0 | 0 | 7 | 0 |
| **Mixed** | 0 | 0 | 0 | 7 |
