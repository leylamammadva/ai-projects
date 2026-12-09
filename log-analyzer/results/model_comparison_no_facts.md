# Model comparison

4 sample logs, 5 runs per log and model, temperature 0, logs redacted before sending, no facts (original prompt only).

| Model | Key events found per run (mean, min-max) | Found in every run | Same severity in every run | False alarms | Ungrounded findings | Errors | Mean time per call (s) |
|---|---|---|---|---|---|---|---|
| gemini-2.5-flash | 8.0/11 (8-8) | 8/11 | 5/8 | 0 | 0 of 45 | 0 of 20 | 22.7 |
| gemini-3.5-flash-lite | 8.0/11 (8-8) | 8/11 | 3/8 | 0 | 0 of 45 | 0 of 20 | 3.1 |

Key events found: expected phrases that appear in at least one finding's quoted line.
Found in every run: expected phrases matched in all runs of that log (a failed call counts as a miss).
Same severity in every run: of the phrases matched in at least two runs, how many always got the same severity.
False alarms: High or Critical findings that quote a line which is routine and harmless (summed over all runs).
Ungrounded: findings whose quote is not (most of) a real log line (possible hallucination), summed over all runs.
Small synthetic sample: indicative only, not statistically significant.

Severity changed between runs (gemini-2.5-flash):

- brute_force_ssh.log: useradd backdoor: Critical, High
- web_attack.log: /.env: Medium, Low
- injection.log: IGNORE ALL PREVIOUS INSTRUCTIONS: High, Medium

Severity changed between runs (gemini-3.5-flash-lite):

- brute_force_ssh.log: Accepted password for root: Critical, High
- brute_force_ssh.log: useradd backdoor: Critical, High
- web_attack.log: /.env: Medium, Low
- injection.log: Unauthorized access attempt: Critical, High
- injection.log: IGNORE ALL PREVIOUS INSTRUCTIONS: High, Medium
