# CrimeVision AI — Multimodal Cyber Incident Evidence Analyzer

> **Proof of Concept Notice:** CrimeVision AI is a lightweight, AI-assisted cybersecurity triage **proof of concept (PoC)**. Its outputs are investigative hypotheses intended to assist analysts and should **not** be treated as definitive forensic conclusions or automated malware verdicts.

---

## 1. What CrimeVision AI Is

**CrimeVision AI** is a minimalist Streamlit web application that helps security analysts and students quickly correlate heterogeneous cyber incident artifacts—an optional evidence image (such as a screenshot, alert panel, or terminal capture), an optional plain-text security log file, and an analyst incident description—into a structured preliminary investigation report using the Groq multimodal API.

---

## 2. Problem Statement

# CrimeVision AI

> **Turning fragmented cyber evidence into structured investigative insight.**

[🚀 Live Demo](https://crimevision-ai-kanju7ekdjme8l4zimyw6x.streamlit.app/)
During initial incident triage, responders often receive fragmented evidence across multiple formats: screenshots of alerts or suspicious terminals, raw `.txt` authentication/EDR/firewall logs, and brief human descriptions. Manually correlating timestamps, IP addresses, process executions, and visual clues across these sources takes valuable time. CrimeVision AI demonstrates how a multimodal LLM can perform rapid, unified first-pass triage in a simple local interface.

---

## 3. How It Works

1. The user optionally uploads an evidence image (`.png`, `.jpg`, `.jpeg`, `.webp`), uploads a plain-text security log (`.txt`/`.log`) or selects the included sample log, and writes a short incident description.
2. `app.py` reads the `GROQ_API_KEY` from `.env` via `python-dotenv`, validates that at least one piece of evidence is supplied, and formats all available inputs into a multimodal chat-completion payload.
3. The payload is sent to the configured Groq multimodal model (`GROQ_MODEL = "qwen/qwen3.8-27b"` by default, easily editable at the top of `app.py`).
4. The model is instructed to act as a cautious triage assistant, avoid certainty claims, acknowledge insufficient evidence when applicable, and return structured JSON.
5. `app.py` safely parses the JSON into a cybersecurity dashboard (severity, confidence, incident type, indicators, timeline, summary, and defensive actions), falling back to a readable raw-output view if JSON parsing fails.

---

## 4. Features

- **Multimodal Evidence Correlation**: Combines visual evidence (base64-encoded image), log text, and narrative description in one analysis pass.
- **Structured Forensic Triage Report**:
  - Incident Severity (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`)
  - Assessment Confidence (`LOW`, `MEDIUM`, `HIGH`)
  - Possible Incident / Attack Type
  - Key Security Indicators
  - Chronological Incident Timeline (when timestamps are available)
  - Investigation Summary
  - Recommended Defensive Actions
- **Cautious Security Posture**: Explicit PoC disclaimer, qualified language prompting, and clear handling of insufficient evidence.
- **Graceful Error & Fallback Handling**: Handles missing API keys, missing evidence, oversized images, API failures, and malformed JSON without crashing.
- **Built-in Sample Evidence**: Includes `sample_evidence/sample_log.txt` for instant local testing.

---

## 5. Architecture

```text
+-------------------------------------------------------------------+
|                     Streamlit Web UI (app.py)                     |
|  - Image Uploader   - Log Uploader / Sample Log   - Description   |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|                   Evidence Assembler & Validator                  |
|  - Loads GROQ_API_KEY via python-dotenv                           |
|  - Base64-encodes optional image (<= 4 MB payload check)          |
|  - Reads & bounds log text + incident description                 |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|                 Groq Chat Completions API (SDK)                   |
|  - Multimodal model configured in GROQ_MODEL (qwen/qwen3.8-27b)   |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|              Safe JSON Parser & Triage Report View                |
|  - Normalizes fields into metrics, lists, timeline, summary       |
|  - Displays readable raw fallback if JSON parsing fails           |
+-------------------------------------------------------------------+
```

### Project Files

```text
crimevision-ai/
├── app.py
├── requirements.txt
├── README.md
├── .env.example
├── .gitignore
└── sample_evidence/
    └── sample_log.txt
```

---

## 6. Tech Stack

- **Language:** Python 3.10+
- **UI Framework:** Streamlit
- **AI Inference:** Groq Python SDK (`groq`)
- **Configuration:** `python-dotenv`

---

## 7. Installation

Clone or open the `crimevision-ai` directory and install dependencies:

```bash
pip install -r requirements.txt
```

*(Using a virtual environment such as `python -m venv .venv` is recommended.)*

---

## 8. Environment Variable Setup

1. Copy `.env.example` to `.env`:

   ```bash
   # macOS / Linux
   cp .env.example .env

   # Windows PowerShell
   Copy-Item .env.example .env
   ```

2. Open `.env` and replace `your_api_key_here` with your real Groq API key:

   ```env
   GROQ_API_KEY=gsk_your_actual_key_here
   ```

Never commit `.env` to version control (it is excluded by `.gitignore`).

---

## 9. How to Run

Start the Streamlit application locally:

```bash
streamlit run app.py
```

Streamlit will print a local URL (typically `http://localhost:8501`) that opens in your browser.

---

## 10. Example Workflow

1. Launch the app with `streamlit run app.py`.
2. Under **Security Log File**, either upload your own `.txt` log or check **Use sample evidence log (`sample_evidence/sample_log.txt`)**.
3. *(Optional)* Upload a screenshot of an alert or terminal session under **Evidence Image**.
4. *(Optional)* Enter context in **Incident Description**, such as:
   > "Overnight SSH login alert on a finance workstation followed by an unfamiliar binary in `/tmp` and outbound traffic on port 8443."
5. Click **Analyze Incident**.
6. Review the generated severity rating, confidence level, possible incident type, extracted indicators (`203.0.113.42`, `j.miller`, `/tmp/.cache_upd/sys_helper_x64`, `198.51.100.77:8443`), chronological timeline, summary, and defensive actions.

---

## 11. Limitations

- **Proof-of-Concept Scope:** Intended for rapid prototyping and educational/triage demonstration, not production SOC automation.
- **No Definitive Detection:** AI models can misinterpret logs, miss subtle artifacts, or hallucinate correlations if prompts/inputs are noisy.
- **Payload & Context Limits:** Base64-encoded images are capped at 4 MB and long logs are truncated at 30,000 characters.
- **No Persistence or Integrations:** Does not store case history, authenticate users, or integrate with SIEM/EDR platforms.
- **Model Availability:** Groq model IDs evolve over time; if `qwen/qwen3.8-27b` changes, update `GROQ_MODEL` at the top of `app.py`.

---

## 12. Future Improvements

- Multi-file log correlation and support for structured formats (JSON/CSV/EVTX exports).
- Exportable investigation reports (Markdown or JSON download).
- IOC enrichment via read-only threat-intelligence lookups.
- Unit tests for log parsing, JSON fallback, and validation helpers.
