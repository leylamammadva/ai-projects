import hashlib
import os

import streamlit as st
from dotenv import load_dotenv
from langchain_google_genai import ChatGoogleGenerativeAI

from analyzer.analysis import SEVERITY_ORDER, is_grounded
from analyzer.export import to_json, to_markdown
from analyzer.facts import extract_facts, format_facts
from analyzer.pipeline import triage
from analyzer.redact import redact, restore
from analyzer.safety import MAX_FILE_CHARS, MAX_PARTS, detect_injection_attempt, prepare_log

PREVIEW_CHARS = 20_000

load_dotenv()

st.set_page_config(page_title="LogSentinel", page_icon="🛡️")
st.title("🛡️ LogSentinel")
st.caption("LLM-assisted security log triage with evidence you can verify")
st.write("Upload a log file to get a first-pass triage. Every finding quotes its log line: always verify it yourself.")

redact_on = st.checkbox("Redact secrets, IP addresses and e-mails before sending to the AI (recommended)", value=True)
st.caption(
    "The log is sent to a third-party API. Usernames, hostnames and secrets in unknown formats are not "
    "detected by redaction, so do not upload logs you are not allowed to share."
)

api_key = os.getenv("GOOGLE_API_KEY", "").strip()
key_missing = not api_key or api_key == "your-key-here"
if key_missing:
    st.error("GOOGLE_API_KEY is not set. Copy .env.example to .env and add your own key, then restart the app.")

uploaded_file = st.file_uploader("Upload Log File", type=["log", "txt"])

if uploaded_file:
    log_text, truncated = prepare_log(uploaded_file.read())
    if truncated:
        st.warning(f"The file is larger than {MAX_FILE_CHARS:,} characters. Only the first part is used.")

    # Redaction and facts are local and cheap, so they are computed before any API call.
    send_text, mapping = redact(log_text) if redact_on else (log_text, {})

    def show(text: str) -> str:
        return restore(text, mapping) if mapping else text

    st.subheader("📄 Log Content")
    st.text_area("Log content", log_text[:PREVIEW_CHARS], height=200, label_visibility="collapsed")
    if len(log_text) > PREVIEW_CHARS:
        st.caption(f"Preview of the first {PREVIEW_CHARS:,} of {len(log_text):,} characters.")

    suspicious = detect_injection_attempt(log_text)
    if suspicious:
        st.warning(
            "This log contains text that looks like instructions to an AI model (possible prompt injection). "
            "The analysis treats the log as data, but review these lines manually:"
        )
        st.code("\n".join(suspicious[:20]), wrap_lines=True)

    facts = format_facts(extract_facts(send_text))
    if facts:
        st.subheader("🧮 Facts computed by code")
        st.caption("Exact counts from the whole log, without AI. They are also given to the model as context.")
        st.code(show(facts), language=None, wrap_lines=True)

    # The result is kept in session_state, so it survives reruns (any widget change reruns the
    # script). It is tied to the exact log text and redaction choice it was produced for.
    run_key = hashlib.sha256(f"{redact_on}\n{log_text}".encode()).hexdigest()

    if st.button("🤖 Analyze with AI", disabled=key_missing):
        model_name = os.getenv("MODEL_NAME", "gemini-2.5-flash")
        llm = ChatGoogleGenerativeAI(model=model_name, google_api_key=api_key, temperature=0)
        with st.spinner("AI is analyzing your logs..."):
            try:
                t = triage(send_text, llm)
            except Exception as exc:
                st.error(f"The analysis failed ({type(exc).__name__}). Check your API key, model name and quota.")
                st.stop()
        st.session_state["result"] = {
            "key": run_key, "triage": t,
            "meta": {
                "source_file": uploaded_file.name, "model": model_name,
                "redaction": "on" if redact_on else "off", "parts_analyzed": len(t.sent_parts),
            },
        }

    result = st.session_state.get("result")
    if result and result["key"] != run_key:
        st.info("The file or the redaction setting changed. Run the analysis again to see results for it.")
    elif result:
        t = result["triage"]
        analysis = t.analysis

        if t.lines_omitted:
            st.info(f"{t.lines_omitted:,} repeated lines were collapsed before sending; the counts are kept.")
        if len(t.sent_parts) > 1:
            st.info(f"The log was analyzed in {len(t.sent_parts)} parts and the findings were merged.")
        if t.parts_skipped:
            st.warning(
                f"{t.parts_skipped} more part(s) were not analyzed (limit: {MAX_PARTS} calls per file). "
                "The facts above still cover the whole log."
            )

        with st.expander("Text sent to the AI"):
            if t.facts:
                st.markdown("**Facts**")
                st.code(t.facts, language=None, wrap_lines=True)
            for i, part in enumerate(t.sent_parts, 1):
                st.markdown(f"**Log, part {i} of {len(t.sent_parts)}**" if len(t.sent_parts) > 1 else "**Log**")
                st.code(part, language=None, wrap_lines=True)

        st.subheader("📊 AI Analysis")
        st.markdown(f"**Summary.** {show(analysis.summary)}")

        findings = sorted(analysis.findings, key=lambda f: SEVERITY_ORDER[f.severity])
        if not findings:
            st.info("No findings reported.")
        for f in findings:
            st.markdown(f"**[{f.severity}] {f.category}**")
            st.code(show(f.line), language=None, wrap_lines=True)
            if not is_grounded(f.line, send_text):
                st.warning("This quoted line was not found in the log. The finding may be invented.")
            st.markdown(f"{show(f.explanation)}\n\n*Recommendation:* {show(f.recommendation)}")
            st.divider()

        st.subheader("📥 Export")
        stem = result["meta"]["source_file"].rsplit(".", 1)[0]
        col_md, col_json = st.columns(2)
        col_md.download_button(
            "Download report (Markdown)",
            to_markdown(analysis, send_text, show, result["meta"], facts=t.facts),
            file_name=f"{stem}-triage.md",
            mime="text/markdown",
            width="stretch",
        )
        col_json.download_button(
            "Download findings (JSON)",
            to_json(analysis, send_text, show, result["meta"], facts=t.facts),
            file_name=f"{stem}-triage.json",
            mime="application/json",
            width="stretch",
        )
        st.caption("Exports contain the restored IPs and e-mails, but never the redacted secrets.")
