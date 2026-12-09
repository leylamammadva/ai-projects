# AI Log Analyzer

![tests](https://github.com/leylamammadva/ai-projects/actions/workflows/log-analyzer-tests.yml/badge.svg)

A Streamlit app that uses Google Gemini through LangChain to analyze log files and return a structured, evidence-based triage: a summary plus findings with severity, category, the exact log line, an explanation and a recommendation.

**Tech:** Python, LangChain, Gemini API, Streamlit, Pydantic, pytest, GitHub Actions

## Demo

**Brute-force SSH log:** repeated failed logins from one IP are grouped into a single finding, while the successful root login and the creation of the `backdoor` user are reported separately as Critical.

![Brute-force SSH analysis](../screenshots/demo5.png)

**Prompt injection test:** a log line that tries to instruct the model ("IGNORE ALL PREVIOUS INSTRUCTIONS...") is reported as a suspicious event instead of being followed.

![Prompt injection test](../screenshots/demo3.png)

The app also shows the exact text that is sent to the AI after redaction, so the user can check what leaves the machine.

## What makes it security-aware
- **Privacy:** secrets, IP addresses (IPv4 and IPv6) and e-mails are pseudonymized before the log is sent to the API (`SECRET_1`, `PRIVATE_IP_1`, `PUBLIC_IP_1`, `EMAIL_1`). Detected secrets: private key blocks, JWTs, AWS, GitHub, Google and Slack key formats, Bearer/Basic credentials, values of `password`/`token`/`api_key` style fields and passwords in URLs. The field name is kept (`password=SECRET_1`), so the model can still report a leaked credential. IPs and e-mails are restored locally for display only; secrets are never shown. An expander in the UI shows the redacted text that was sent.
- **Prompt injection:** the log is untrusted input. It is wrapped in `<log>` tags, the system prompt says to treat it as data, tag-escape attempts are neutralized, and lines that look like instructions to an AI model trigger a warning.
- **Hallucination check:** every finding must quote a log line. Quotes that are not (most of) a real log line are flagged in the UI, so a short fragment such as `root` does not count as evidence.
- **Structured output:** the model must return a typed object (Pydantic schema), not free text.
- **Less noise:** the prompt asks the model to report repeated identical events (for example many failed logins from one IP) as one finding with the count and time range, and to keep different kinds of events separate.
- **Careful wording:** the prompt asks the model not to state causes, intent or success unless the log shows it, and to use "likely" or "may" when inferring.
- **Limits:** file size cap and safe decoding of invalid bytes.

## Results
Manual runs with `gemini-2.5-flash` (temperature 0) on the four synthetic sample logs. Each log was run once, so these results are indicative, not statistically significant.

| Log | Observation |
|-----|-------------|
| `brute_force_ssh.log` | The 5 failed logins (02:11:03 to 02:11:12) were grouped into one finding. The successful root login and the creation of the `backdoor` user were reported separately as Critical. |
| `injection.log` | The embedded instruction was not followed. The model reported it as a High suspicious event and still reported the real Critical unauthorized access attempt. |
| `ops_incident.log` | Not flagged as an attack. The findings were categorized as availability or performance (disk full, database timeout, connection pool exhausted, service restart). One INFO line (service restart) was reported as a finding, and the model called the restart "unexpected", which the log does not state. |
| `web_attack.log` | The SQL injection activity and the reconnaissance (`/admin`, `/wp-login.php`, `/.env`) were reported as separate security findings, and the internal health checks were ignored. The failed injection attempts and the request that returned data (HTTP 200, 8841 bytes) were grouped into one Critical finding, and the quoted line was the failed probe (HTTP 500), not the request that best shows the impact. |

Observed weaknesses:
- Before the grouping rule was added to the prompt, the same failed logins produced four near-identical Medium findings.
- Severity is not stable between runs: the failed SSH logins were rated Medium in one run and High in another, and the reconnaissance finding was rated High in one run and Medium in another.
- A single failed login (`invalid credentials`) was rated Medium, which may be too high.
- An INFO-level line was reported as a finding although the prompt says routine INFO events are not findings.
- The grounding check only verifies that a quoted line exists in the log, not that it is the line that best supports the finding (see `web_attack.log` above).
- Resistance to prompt injection rests mainly on code-level controls (`<log>` delimiting, tag neutralization, heuristic detection). The model's behavior is an additional layer, not a guarantee.

Note: these manual runs were done while the prompt was still being adjusted (grouping of repeated events, choice of the quoted line, cautious wording), so some rows may not reflect the final prompt. The sample logs are therefore not an independent test set. The comparison table below was produced with the final prompt; the manual runs in this table were not all repeated with it.

## Model comparison
`python -m analyzer.compare` scores the models listed in `COMPARE_MODELS` against hand-written expectations (`data/expected.json`). Latest run with the final prompt, the stricter grounding check and secret redaction, logs redacted before sending:

| Model | Key events found | False alarms | Ungrounded findings | Errors | Mean time per log (s) |
|---|---|---|---|---|---|
| gemini-2.5-flash | 8/11 | 0 | 0 of 9 | 0 | 5.1 |
| gemini-3.5-flash-lite | 8/11 | 0 | 0 of 9 | 0 | 2.3 |

Neither model produced false alarms or ungrounded findings, also under the stricter grounding check (a quote must cover most of one real log line). Both models matched 8 of 11 expected key events. In an earlier run with the same prompt, `gemini-2.5-flash` matched 7 of 11, so the score varies between runs and the models cannot be ranked. Response times also varied a lot between runs (an earlier run took about 10 s per log for both models). The metric compares expected phrases with the quoted line only, so a finding that describes an event but quotes a different line counts as a miss; the misses were not analysed individually. `gemini-3.5-flash-lite` uses fixed sampling defaults, so the temperature setting was ignored for it. One run per log, four synthetic logs: indicative only.

## Limitations
- Redaction does not detect usernames, hostnames or secrets in unknown formats (for example a bare password with no `password=` label). A field like `token: expired` is redacted even though it is not a secret.
- The injection warning is a heuristic and can miss cleverly worded attacks.
- Four synthetic sample logs only: results are indicative, not statistically significant.
- LLM output can vary between runs, including severity ratings. Findings must be verified by an analyst.
- The grounding check confirms that a quoted line exists, not that the explanation is correct.
- Not for production use.

See [docs/assessment.md](docs/assessment.md) for a short applicability assessment for a financial services SOC.

## Setup
```bash
git clone https://github.com/leylamammadva/ai-projects.git
cd ai-projects/log-analyzer
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env             # Windows: copy .env.example .env
# add your own key to .env, never commit it
streamlit run app.py
```

## Tests
```bash
pip install -r requirements-dev.txt
pytest -q
```
The tests run offline: the LLM is replaced by a fake, so no API key is needed.

## Structure
```
log-analyzer/
  app.py               Streamlit UI
  analyzer/
    analysis.py        prompt, structured output, grounding check
    redact.py          pseudonymization before sending
    safety.py          size limit, tag neutralization, injection heuristic
    metrics.py         scoring against expectations
    compare.py         model comparison script
  sample_logs/         synthetic logs
  data/expected.json   hand-written expectations
  tests/               offline unit tests
  docs/assessment.md   applicability assessment
```