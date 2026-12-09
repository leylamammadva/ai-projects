# AI Projects

[![sentiment-tests](https://github.com/leylamammadva/ai-projects/actions/workflows/sentiment-tests.yml/badge.svg)](https://github.com/leylamammadva/ai-projects/actions/workflows/sentiment-tests.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Small AI projects built with Python, LangChain and the Gemini API.

## 🛡️ LogSentinel → [own repository](https://github.com/leylamammadva/logsentinel)

LLM-assisted security log triage with evidence you can verify. Findings quote the exact log line and are checked against the source, counts are computed by code, secrets, IPs and e-mails are pseudonymized before the log leaves the machine, and the prompt is hardened against injection. Includes offline tests, CI and a repeated-run model evaluation.

**[▶ Live demo](https://logsentinel-demo.streamlit.app/)**

LogSentinel started in this repository and now lives in [leylamammadva/logsentinel](https://github.com/leylamammadva/logsentinel) with its full history.

## 😊 AI Sentiment Analyzer

Classifies a text as **Positive, Negative, Neutral or Mixed**, names up to three emotions and quotes the phrases that support the decision. Each quoted phrase is checked against the text, and phrases that are not found are flagged as possibly invented.

**[▶ Live demo](https://leyla-sentiment.streamlit.app/)**: pick an example (sarcasm, negation, mixed, prompt injection) and enter your own free [Gemini API key](https://aistudio.google.com/apikey).

![Sentiment Analyzer live demo](screenshots/sentiment-demo.png)

**Design choices**
- **Structured output.** The model returns a typed object (Pydantic), not free text.
- **Checkable evidence instead of a confidence score.** Earlier versions showed a "confidence" percentage, but a score the model reports about itself is not a measured accuracy. It was replaced by quoted evidence that can be verified.
- **Prompt injection.** The text is wrapped in `<text>` tags, treated as data, and attempts to close the tag are neutralized.
- **Mixed as its own label**, for texts with clear positive and negative parts ("great camera, awful battery").

**Evaluation.** `python -m sentiment.evaluate` scores the classifier on [40 hand-written examples](sentiment-analyzer/data/eval_set.jsonl) in five groups: plain, negation, sarcasm, mixed and prompt injection. With `gemini-2.5-flash` (one run, temperature 0) all 40 were classified correctly and all 72 evidence phrases were found verbatim ([results](sentiment-analyzer/results/evaluation.md)).

This says more about the test set than about the model: the examples were written to be unambiguous, so they show that the basic cases, sarcasm and the injection attempts are handled, but they are too easy to compare models or to estimate accuracy on real text. A fair estimate needs a public labelled dataset with ambiguous, domain-specific and longer texts.

**Tech:** Python · LangChain · Gemini API · Pydantic · Streamlit · pytest · GitHub Actions

### Setup

```bash
git clone https://github.com/leylamammadva/ai-projects.git
cd ai-projects/sentiment-analyzer
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```

Without a `GOOGLE_API_KEY` in a `.env` file the app asks for a key and keeps it only for the session.

```bash
pip install -r requirements-dev.txt
pytest -q          # offline, the model is replaced by a fake
ruff check .
```

## License

[MIT](LICENSE)
