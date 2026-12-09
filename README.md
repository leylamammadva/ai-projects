# 🤖 AI Projects

Small AI projects built with Python, LangChain and the Gemini API.

## 🛡️ LogSentinel → [own repository](https://github.com/leylamammadva/logsentinel)
LLM-assisted security log triage with evidence you can verify. Findings quote the exact log line and are checked against the source, counts are computed by code, secrets, IPs and e-mails are pseudonymized before the log leaves the machine, and the prompt is hardened against injection. Includes offline tests, CI and a repeated-run model evaluation.

LogSentinel started in this repository and now lives in [leylamammadva/logsentinel](https://github.com/leylamammadva/logsentinel) with its full history.

## 😊 AI Sentiment Analyzer
NLP sentiment analysis with Google Gemini. Returns sentiment, key emotions and reasoning. The confidence score is reported by the model itself and is not a measured accuracy.

**Tech:** Python, LangChain, Gemini API, Streamlit

![Sentiment Analyzer demo](screenshots/sentiment1.png)

### Setup
```bash
git clone https://github.com/leylamammadva/ai-projects.git
cd ai-projects
pip install -r requirements.txt
```
Create a `.env` file with `GOOGLE_API_KEY=your_api_key_here` (never commit it), then run:
```bash
streamlit run sentiment-analyzer/app.py
```

## License

[MIT](LICENSE)
