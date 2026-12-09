import base64
import html
import json
import os
import re
from pathlib import Path

import streamlit as st
from dotenv import load_dotenv
from groq import Groq

# Easy-to-edit Groq multimodal model setting.
# Swap this model ID if Groq deprecates it or you want to test another vision model.
GROQ_MODEL = "qwen/qwen3.8-27b"

MAX_BASE64_IMAGE_BYTES = 4 * 1024 * 1024
MAX_LOG_CHARS = 30000
SAMPLE_LOG_PATH = Path(__file__).parent / "sample_evidence" / "sample_log.txt"

VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
VALID_CONFIDENCES = {"LOW", "MEDIUM", "HIGH"}

SYSTEM_PROMPT = """You are a cautious cyber-forensic triage assistant for an AI-assisted proof of concept.
Analyze all provided evidence together (image, security logs, and incident description).

Strict rules:
1. Never claim with certainty that malware, compromise, or an attack occurred. Use qualified, evidence-based phrasing (e.g., "possible", "indicators suggest", "consistent with").
2. Only cite indicators, IP addresses, filenames, users, and timestamps that appear in the provided evidence. Never invent details.
3. If the provided evidence is insufficient or ambiguous, state that clearly in the summary and recommendations, and set confidence to "LOW".
4. Return ONLY a valid JSON object with these exact keys:
   - "severity": one of "LOW", "MEDIUM", "HIGH", "CRITICAL"
   - "incident_type": short string naming the possible incident or attack type (or "Insufficient Evidence")
   - "indicators": list of strings describing key security indicators found
   - "timeline": list of strings with ordered chronological events if timestamps exist, otherwise an empty list []
   - "summary": concise explanation of what may have happened based strictly on the evidence
   - "recommendations": list of practical defensive next steps
   - "confidence": one of "LOW", "MEDIUM", "HIGH"
"""

DISCLAIMER_TEXT = (
    "Proof-of-Concept Disclaimer: CrimeVision AI is an AI-assisted triage tool. "
    "Outputs are investigative hypotheses, not definitive forensic conclusions, "
    "and do not verify malware or attacks with certainty."
)


def load_api_key() -> str:
    load_dotenv()
    return os.getenv("GROQ_API_KEY", "").strip()


def apply_security_theme() -> None:
    is_dark = getattr(st.context.theme, "type", None) == "dark"

    if is_dark:
        tokens = """
            --cv-bg: #191414;
            --cv-card: #231C1C;
            --cv-surface-muted: #2E2424;
            --cv-surface-soft: #282020;
            --cv-peach: #46322F;
            --cv-pink: #D6A0AC;
            --cv-rose: #C47B89;
            --cv-rose-hover: #B06675;
            --cv-brick: #D896A0;
            --cv-text: #F4ECE6;
            --cv-text-muted: #BBAEAA;
            --cv-border: #4A3B38;
            --cv-shadow: 0 6px 22px rgba(10, 6, 6, 0.35);
            --cv-shadow-hover: 0 10px 26px rgba(10, 6, 6, 0.48);
            --cv-low-bg: #1F3025;
            --cv-low-fg: #9CD1A9;
            --cv-low-border: #355440;
            --cv-med-bg: #352A1B;
            --cv-med-fg: #E8C382;
            --cv-med-border: #5A462B;
            --cv-high-bg: #3B2125;
            --cv-high-fg: #EBA6AE;
            --cv-high-border: #683840;
            --cv-crit-bg: #461C22;
            --cv-crit-fg: #F39AA5;
            --cv-crit-border: #7A323C;
            --cv-count-bg: #362629;
            --cv-count-fg: #E6B8C1;
            --cv-count-border: #5C4045;
        """
    else:
        tokens = """
            --cv-bg: #F8F3EE;
            --cv-card: #FFFDFC;
            --cv-surface-muted: #E9DDD2;
            --cv-surface-soft: #F3ECE5;
            --cv-peach: #E8C8BC;
            --cv-pink: #C98F9D;
            --cv-rose: #B86F7D;
            --cv-rose-hover: #9F5961;
            --cv-brick: #9F5961;
            --cv-text: #3F3432;
            --cv-text-muted: #766866;
            --cv-border: #DCCBC1;
            --cv-shadow: 0 4px 18px rgba(63, 52, 50, 0.05);
            --cv-shadow-hover: 0 8px 24px rgba(159, 89, 97, 0.10);
            --cv-low-bg: #E3ECE4;
            --cv-low-fg: #2F5A3B;
            --cv-low-border: #BFD3C2;
            --cv-med-bg: #F6E9D2;
            --cv-med-fg: #7A5218;
            --cv-med-border: #E3C99E;
            --cv-high-bg: #F4DFDF;
            --cv-high-fg: #8F3D46;
            --cv-high-border: #DFB6BA;
            --cv-crit-bg: #ECD2D5;
            --cv-crit-fg: #6E242D;
            --cv-crit-border: #CE9BA1;
            --cv-count-bg: #F3E4E6;
            --cv-count-fg: #8F4955;
            --cv-count-border: #DFC2C7;
        """

    st.html(
        f"""
        <style>
        :root {{
            {tokens}
        }}

        .cv-hero {{
            background: var(--cv-card);
            border: 1px solid var(--cv-border);
            border-radius: 18px;
            padding: 1.55rem 1.75rem;
            box-shadow: var(--cv-shadow);
            margin-bottom: 0.9rem;
            position: relative;
            overflow: hidden;
        }}
        .cv-hero::before {{
            content: "";
            position: absolute;
            top: 0;
            left: 0;
            right: 0;
            height: 4px;
            background: var(--cv-rose);
        }}
        .cv-eyebrow {{
            display: inline-flex;
            align-items: center;
            gap: 0.45rem;
            font-size: 0.72rem;
            font-weight: 600;
            letter-spacing: 0.11em;
            text-transform: uppercase;
            color: var(--cv-brick);
            background: var(--cv-surface-soft);
            border: 1px solid var(--cv-border);
            border-radius: 999px;
            padding: 0.28rem 0.75rem;
            margin-bottom: 0.75rem;
        }}
        .cv-eyebrow-dot {{
            width: 7px;
            height: 7px;
            border-radius: 50%;
            background: var(--cv-rose);
            display: inline-block;
        }}
        .cv-title {{
            font-size: clamp(1.75rem, 3vw, 2.3rem);
            font-weight: 700;
            letter-spacing: -0.025em;
            line-height: 1.15;
            color: var(--cv-text);
            margin: 0;
        }}
        .cv-subtitle {{
            font-size: 1.02rem;
            font-weight: 400;
            line-height: 1.5;
            color: var(--cv-text-muted);
            margin: 0.35rem 0 0 0;
        }}

        .cv-disclaimer {{
            display: flex;
            align-items: flex-start;
            gap: 0.7rem;
            background: var(--cv-surface-soft);
            border: 1px solid var(--cv-border);
            border-radius: 14px;
            padding: 0.85rem 1.1rem;
            margin-bottom: 1.25rem;
            color: var(--cv-text-muted);
            font-size: 0.88rem;
            line-height: 1.55;
        }}
        .cv-disclaimer-icon {{
            flex-shrink: 0;
            margin-top: 0.12rem;
            color: var(--cv-rose);
        }}

        .st-key-evidence_workspace {{
            background: var(--cv-card);
            border: 1px solid var(--cv-border) !important;
            border-radius: 18px !important;
            padding: 1.35rem 1.45rem !important;
            box-shadow: var(--cv-shadow);
            transition: border-color 0.2s ease, box-shadow 0.2s ease;
        }}
        .st-key-evidence_workspace:hover {{
            border-color: var(--cv-pink) !important;
        }}
        .st-key-evidence_workspace textarea {{
            border-radius: 14px !important;
            border: 1px solid var(--cv-border) !important;
            background: var(--cv-surface-soft) !important;
            color: var(--cv-text) !important;
            transition: border-color 0.2s ease, box-shadow 0.2s ease;
        }}
        .st-key-evidence_workspace textarea:focus {{
            border-color: var(--cv-rose) !important;
            box-shadow: 0 0 0 3px rgba(184, 111, 125, 0.20) !important;
        }}

        .cv-section-heading {{
            margin: 0 0 0.2rem 0;
            font-size: 1.15rem;
            font-weight: 600;
            color: var(--cv-text);
            letter-spacing: -0.01em;
        }}
        .cv-section-caption {{
            margin: 0 0 0.9rem 0;
            font-size: 0.88rem;
            color: var(--cv-text-muted);
        }}

        .st-key-analyze_btn {{
            margin-top: 0.75rem;
        }}
        .st-key-analyze_btn button {{
            background-color: var(--cv-rose) !important;
            color: #FFFDFC !important;
            border: 1px solid var(--cv-rose) !important;
            border-radius: 14px !important;
            padding: 0.72rem 1.5rem !important;
            font-weight: 600 !important;
            font-size: 0.98rem !important;
            letter-spacing: 0.01em;
            box-shadow: 0 4px 14px rgba(159, 89, 97, 0.22);
            transition: background-color 0.18s ease, transform 0.18s ease, box-shadow 0.18s ease !important;
        }}
        .st-key-analyze_btn button:hover {{
            background-color: var(--cv-rose-hover) !important;
            border-color: var(--cv-rose-hover) !important;
            transform: translateY(-1px);
            box-shadow: 0 6px 18px rgba(159, 89, 97, 0.28);
        }}
        .st-key-analyze_btn button:focus-visible {{
            outline: none !important;
            box-shadow: 0 0 0 3px rgba(184, 111, 125, 0.35) !important;
        }}

        .st-key-new_investigation_btn button {{
            background-color: var(--cv-surface-muted) !important;
            color: var(--cv-text) !important;
            border: 1px solid var(--cv-border) !important;
            border-radius: 14px !important;
            padding: 0.62rem 1.35rem !important;
            font-weight: 500 !important;
            font-size: 0.94rem !important;
            transition: background-color 0.18s ease, border-color 0.18s ease, transform 0.18s ease !important;
        }}
        .st-key-new_investigation_btn button:hover {{
            background-color: var(--cv-peach) !important;
            border-color: var(--cv-rose) !important;
            transform: translateY(-1px);
        }}
        .st-key-new_investigation_btn button:focus-visible {{
            outline: none !important;
            box-shadow: 0 0 0 3px rgba(184, 111, 125, 0.30) !important;
        }}

        .cv-report-header {{
            margin-top: 1.5rem;
            margin-bottom: 1rem;
            padding-bottom: 0.85rem;
            border-bottom: 1px solid var(--cv-border);
            display: flex;
            flex-wrap: wrap;
            align-items: flex-end;
            justify-content: space-between;
            gap: 0.75rem;
        }}
        .cv-report-kicker {{
            font-size: 0.72rem;
            font-weight: 600;
            letter-spacing: 0.1em;
            text-transform: uppercase;
            color: var(--cv-brick);
            margin-bottom: 0.25rem;
        }}
        .cv-report-title {{
            font-size: 1.55rem;
            font-weight: 700;
            letter-spacing: -0.02em;
            color: var(--cv-text);
            margin: 0;
        }}
        .cv-report-meta {{
            font-size: 0.84rem;
            color: var(--cv-text-muted);
            background: var(--cv-surface-soft);
            border: 1px solid var(--cv-border);
            border-radius: 999px;
            padding: 0.3rem 0.8rem;
        }}

        .cv-metric-card {{
            background: var(--cv-card);
            border: 1px solid var(--cv-border);
            border-radius: 16px;
            padding: 1.1rem 1.15rem;
            box-shadow: var(--cv-shadow);
            display: flex;
            flex-direction: column;
            align-items: flex-start;
            justify-content: space-between;
            min-height: 112px;
            transition: border-color 0.2s ease, transform 0.2s ease;
        }}
        .cv-metric-card:hover {{
            border-color: var(--cv-pink);
            transform: translateY(-1px);
        }}
        .cv-metric-label {{
            font-size: 0.73rem;
            font-weight: 600;
            letter-spacing: 0.08em;
            text-transform: uppercase;
            color: var(--cv-text-muted);
            margin-bottom: 0.65rem;
        }}
        .cv-status-badge {{
            display: inline-flex;
            align-items: center;
            gap: 0.45rem;
            padding: 0.36rem 0.85rem;
            border-radius: 999px;
            font-size: 0.88rem;
            font-weight: 600;
            letter-spacing: 0.04em;
            border: 1px solid transparent;
        }}
        .cv-status-dot {{
            width: 8px;
            height: 8px;
            border-radius: 50%;
            background: currentColor;
            opacity: 0.85;
        }}
        .cv-badge-low {{
            background: var(--cv-low-bg);
            color: var(--cv-low-fg);
            border-color: var(--cv-low-border);
        }}
        .cv-badge-medium {{
            background: var(--cv-med-bg);
            color: var(--cv-med-fg);
            border-color: var(--cv-med-border);
        }}
        .cv-badge-high {{
            background: var(--cv-high-bg);
            color: var(--cv-high-fg);
            border-color: var(--cv-high-border);
        }}
        .cv-badge-critical {{
            background: var(--cv-crit-bg);
            color: var(--cv-crit-fg);
            border-color: var(--cv-crit-border);
        }}
        .cv-badge-count {{
            background: var(--cv-count-bg);
            color: var(--cv-count-fg);
            border-color: var(--cv-count-border);
        }}
        .cv-metric-sub {{
            font-size: 0.78rem;
            color: var(--cv-text-muted);
            margin-top: 0.5rem;
        }}

        .cv-card {{
            background: var(--cv-card);
            border: 1px solid var(--cv-border);
            border-radius: 16px;
            padding: 1.2rem 1.35rem;
            box-shadow: var(--cv-shadow);
            margin-bottom: 1rem;
            overflow-wrap: anywhere;
        }}
        .cv-card-title {{
            font-size: 0.78rem;
            font-weight: 600;
            letter-spacing: 0.08em;
            text-transform: uppercase;
            color: var(--cv-text-muted);
            margin: 0 0 0.45rem 0;
        }}
        .cv-incident-value {{
            font-size: 1.2rem;
            font-weight: 600;
            color: var(--cv-text);
            margin: 0;
            line-height: 1.4;
        }}
        .cv-summary-text {{
            font-size: 0.97rem;
            line-height: 1.7;
            color: var(--cv-text);
            margin: 0;
        }}

        .cv-panel-title {{
            font-size: 1.05rem;
            font-weight: 600;
            color: var(--cv-text);
            margin: 0.4rem 0 0.75rem 0;
            letter-spacing: -0.01em;
        }}

        .cv-indicator-list {{
            display: flex;
            flex-direction: column;
            gap: 0.6rem;
        }}
        .cv-indicator-item {{
            display: flex;
            align-items: flex-start;
            gap: 0.65rem;
            background: var(--cv-surface-soft);
            border: 1px solid var(--cv-border);
            border-radius: 14px;
            padding: 0.78rem 0.95rem;
            font-size: 0.91rem;
            line-height: 1.5;
            color: var(--cv-text);
            overflow-wrap: anywhere;
            transition: border-color 0.18s ease, background-color 0.18s ease;
        }}
        .cv-indicator-item:hover {{
            border-color: var(--cv-pink);
            background: var(--cv-card);
        }}
        .cv-indicator-marker {{
            width: 8px;
            height: 8px;
            border-radius: 50%;
            background: var(--cv-rose);
            margin-top: 0.42rem;
            flex-shrink: 0;
        }}

        .cv-timeline {{
            position: relative;
            padding-left: 1.45rem;
            display: flex;
            flex-direction: column;
            gap: 0.75rem;
        }}
        .cv-timeline::before {{
            content: "";
            position: absolute;
            left: 0.42rem;
            top: 0.55rem;
            bottom: 0.55rem;
            width: 2px;
            background: var(--cv-border);
            border-radius: 2px;
        }}
        .cv-timeline-item {{
            position: relative;
            background: var(--cv-card);
            border: 1px solid var(--cv-border);
            border-radius: 14px;
            padding: 0.78rem 0.95rem;
            box-shadow: var(--cv-shadow);
            overflow-wrap: anywhere;
            transition: border-color 0.18s ease;
        }}
        .cv-timeline-item:hover {{
            border-color: var(--cv-pink);
        }}
        .cv-timeline-item::before {{
            content: "";
            position: absolute;
            left: -1.32rem;
            top: 1.05rem;
            width: 10px;
            height: 10px;
            border-radius: 50%;
            background: var(--cv-rose);
            box-shadow: 0 0 0 4px var(--cv-peach);
        }}
        .cv-timeline-ts {{
            display: inline-block;
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.76rem;
            font-weight: 500;
            color: var(--cv-brick);
            background: var(--cv-surface-soft);
            border: 1px solid var(--cv-border);
            border-radius: 8px;
            padding: 0.14rem 0.5rem;
            margin-bottom: 0.35rem;
        }}
        .cv-timeline-body {{
            font-size: 0.9rem;
            line-height: 1.5;
            color: var(--cv-text);
            margin: 0;
        }}

        .cv-action-list {{
            display: flex;
            flex-direction: column;
            gap: 0.65rem;
            margin-bottom: 1rem;
        }}
        .cv-action-item {{
            display: flex;
            align-items: flex-start;
            gap: 0.8rem;
            background: var(--cv-card);
            border: 1px solid var(--cv-border);
            border-radius: 14px;
            padding: 0.85rem 1.05rem;
            box-shadow: var(--cv-shadow);
            font-size: 0.93rem;
            line-height: 1.55;
            color: var(--cv-text);
            overflow-wrap: anywhere;
            transition: border-color 0.18s ease;
        }}
        .cv-action-item:hover {{
            border-color: var(--cv-pink);
        }}
        .cv-action-index {{
            flex-shrink: 0;
            min-width: 28px;
            height: 28px;
            border-radius: 9px;
            background: var(--cv-peach);
            color: var(--cv-text);
            border: 1px solid var(--cv-border);
            font-size: 0.78rem;
            font-weight: 600;
            display: inline-flex;
            align-items: center;
            justify-content: center;
        }}

        .cv-empty-box {{
            background: var(--cv-surface-soft);
            border: 1px dashed var(--cv-border);
            border-radius: 14px;
            padding: 0.9rem 1rem;
            font-size: 0.89rem;
            color: var(--cv-text-muted);
        }}

        .st-key-raw_output_expander {{
            margin-top: 0.5rem;
        }}

        @media (max-width: 640px) {{
            .cv-hero {{
                padding: 1.2rem 1.15rem;
            }}
            .cv-metric-card {{
                min-height: auto;
            }}
        }}
        </style>
        """
    )


def encode_uploaded_image(uploaded_image) -> tuple[str | None, str | None, str | None]:
    raw_bytes = uploaded_image.getvalue()
    b64_text = base64.b64encode(raw_bytes).decode("utf-8")
    if len(b64_text.encode("utf-8")) > MAX_BASE64_IMAGE_BYTES:
        return None, None, "Uploaded image exceeds the 4 MB base64 payload limit. Please upload a smaller image."

    mime_type = uploaded_image.type or "image/png"
    return b64_text, mime_type, None


def read_log_text(uploaded_log, use_sample_log: bool) -> tuple[str, str | None]:
    if uploaded_log is not None:
        text = uploaded_log.getvalue().decode("utf-8", errors="replace").strip()
        source_label = f"Uploaded file ({uploaded_log.name})"
    elif use_sample_log and SAMPLE_LOG_PATH.exists():
        text = SAMPLE_LOG_PATH.read_text(encoding="utf-8", errors="replace").strip()
        source_label = "Sample log (sample_evidence/sample_log.txt)"
    else:
        return "", None

    if len(text) > MAX_LOG_CHARS:
        text = text[:MAX_LOG_CHARS] + "\n...[log truncated to fit prompt limits]..."
    return text, source_label


def build_user_content(
    description: str,
    log_text: str,
    image_b64: str | None,
    image_mime: str | None,
) -> list[dict]:
    sections = ["Analyze the following cyber incident evidence and return the required JSON report."]

    if description.strip():
        sections.append(f"### Incident Description\n{description.strip()}")
    else:
        sections.append("### Incident Description\n(Not provided)")

    if log_text:
        sections.append(f"### Security Log Evidence\n```\n{log_text}\n```")
    else:
        sections.append("### Security Log Evidence\n(Not provided)")

    if image_b64:
        sections.append(
            "### Visual Evidence\nAn evidence image is attached. Inspect it for visible alerts, commands, hosts, IPs, timestamps, or UI artifacts."
        )
    else:
        sections.append("### Visual Evidence\n(Not provided)")

    content: list[dict] = [{"type": "text", "text": "\n\n".join(sections)}]

    if image_b64 and image_mime:
        content.append(
            {
                "type": "image_url",
                "image_url": {"url": f"data:{image_mime};base64,{image_b64}"},
            }
        )

    return content


def analyze_with_groq(api_key: str, user_content: list[dict]) -> str:
    client = Groq(api_key=api_key)
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_content},
    ]

    try:
        response = client.chat.completions.create(
            model=GROQ_MODEL,
            messages=messages,
            response_format={"type": "json_object"},
            temperature=0.2,
        )
    except Exception as exc:
        # Fallback if a custom model rejects response_format={"type": "json_object"}
        if "response_format" in str(exc).lower():
            response = client.chat.completions.create(
                model=GROQ_MODEL,
                messages=messages,
                temperature=0.2,
            )
        else:
            raise

    return response.choices[0].message.content or ""


def parse_report_json(raw_text: str) -> dict | None:
    cleaned = raw_text.strip()
    cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\s*```$", "", cleaned)

    candidates = [cleaned]
    match = re.search(r"\{.*\}", cleaned, flags=re.DOTALL)
    if match:
        candidates.append(match.group(0))

    for candidate in candidates:
        try:
            data = json.loads(candidate)
            if isinstance(data, dict):
                return normalize_report(data)
        except json.JSONDecodeError:
            continue

    return None


def normalize_list(value) -> list[str]:
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, str) and value.strip():
        return [value.strip()]
    return []


def normalize_report(data: dict) -> dict:
    severity = str(data.get("severity", "LOW")).strip().upper()
    if severity not in VALID_SEVERITIES:
        severity = "LOW"

    confidence = str(data.get("confidence", "LOW")).strip().upper()
    if confidence not in VALID_CONFIDENCES:
        confidence = "LOW"

    return {
        "severity": severity,
        "incident_type": str(data.get("incident_type", "Unclassified / Insufficient Evidence")).strip(),
        "indicators": normalize_list(data.get("indicators")),
        "timeline": normalize_list(data.get("timeline")),
        "summary": str(data.get("summary", "No summary provided.")).strip(),
        "recommendations": normalize_list(data.get("recommendations")),
        "confidence": confidence,
    }


def render_severity_badge(severity: str) -> str:
    badge_class = {
        "LOW": "cv-badge-low",
        "MEDIUM": "cv-badge-medium",
        "HIGH": "cv-badge-high",
        "CRITICAL": "cv-badge-critical",
    }.get(severity, "cv-badge-low")
    safe_severity = html.escape(severity)
    return (
        f'<span class="cv-status-badge {badge_class}">'
        f'<span class="cv-status-dot"></span>{safe_severity}</span>'
    )


def render_confidence_badge(confidence: str) -> str:
    badge_class = {
        "HIGH": "cv-badge-low",
        "MEDIUM": "cv-badge-medium",
        "LOW": "cv-badge-high",
    }.get(confidence, "cv-badge-medium")
    safe_confidence = html.escape(confidence)
    return (
        f'<span class="cv-status-badge {badge_class}">'
        f'<span class="cv-status-dot"></span>{safe_confidence}</span>'
    )


def split_timeline_event(event_text: str) -> tuple[str | None, str]:
    pattern = re.compile(
        r"^\[?(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?Z?(?:\s*[A-Z]{2,5})?|\d{2}:\d{2}(?::\d{2})?(?:\s*[A-Z]{2,5})?)\]?(?:\s*[-–—:|]\s*|\s+)(.+)$"
    )
    match = pattern.match(event_text.strip())
    if match:
        return match.group(1).strip(), match.group(2).strip()
    return None, event_text.strip()


def render_report(report: dict, raw_response: str, evidence_sources: list[str]) -> None:
    safe_sources = html.escape(", ".join(evidence_sources)) if evidence_sources else "Provided evidence"
    st.html(
        f"""
        <div class="cv-report-header">
            <div>
                <div class="cv-report-kicker">Investigation Output</div>
                <h2 class="cv-report-title">Cyber-Forensic Investigation Report</h2>
            </div>
            <div class="cv-report-meta">Sources: {safe_sources}</div>
        </div>
        """
    )

    col1, col2, col3 = st.columns(3, gap="medium")
    with col1:
        st.html(
            f"""
            <div class="cv-metric-card">
                <div class="cv-metric-label">Incident Severity</div>
                {render_severity_badge(report["severity"])}
                <div class="cv-metric-sub">AI triage risk level</div>
            </div>
            """
        )
    with col2:
        st.html(
            f"""
            <div class="cv-metric-card">
                <div class="cv-metric-label">Assessment Confidence</div>
                {render_confidence_badge(report["confidence"])}
                <div class="cv-metric-sub">Evidence sufficiency</div>
            </div>
            """
        )
    with col3:
        indicator_count = len(report["indicators"])
        st.html(
            f"""
            <div class="cv-metric-card">
                <div class="cv-metric-label">Key Indicators Found</div>
                <span class="cv-status-badge cv-badge-count">{indicator_count}</span>
                <div class="cv-metric-sub">Extracted forensic artifacts</div>
            </div>
            """
        )

    st.space("small")

    incident_type_safe = html.escape(report["incident_type"])
    st.html(
        f"""
        <div class="cv-card">
            <div class="cv-card-title">Possible Incident / Attack Type</div>
            <p class="cv-incident-value">{incident_type_safe}</p>
        </div>
        """
    )

    summary_safe = html.escape(report["summary"])
    st.html(
        f"""
        <div class="cv-card">
            <div class="cv-card-title">Investigation Summary</div>
            <p class="cv-summary-text">{summary_safe}</p>
        </div>
        """
    )

    left_col, right_col = st.columns(2, gap="large")

    with left_col:
        st.html('<h3 class="cv-panel-title">Key Security Indicators</h3>')
        if report["indicators"]:
            items_html = "".join(
                f'<div class="cv-indicator-item">'
                f'<span class="cv-indicator-marker"></span>'
                f'<span>{html.escape(item)}</span>'
                f"</div>"
                for item in report["indicators"]
            )
            st.html(f'<div class="cv-indicator-list">{items_html}</div>')
        else:
            st.html(
                '<div class="cv-empty-box">No specific security indicators were extracted from the provided evidence.</div>'
            )

    with right_col:
        st.html('<h3 class="cv-panel-title">Incident Timeline</h3>')
        if report["timeline"]:
            timeline_html_parts = []
            for event in report["timeline"]:
                timestamp, description = split_timeline_event(event)
                ts_html = (
                    f'<div class="cv-timeline-ts">{html.escape(timestamp)}</div>'
                    if timestamp
                    else ""
                )
                timeline_html_parts.append(
                    f'<div class="cv-timeline-item">{ts_html}'
                    f'<p class="cv-timeline-body">{html.escape(description)}</p></div>'
                )
            st.html(f'<div class="cv-timeline">{"".join(timeline_html_parts)}</div>')
        else:
            st.html(
                '<div class="cv-empty-box">No chronological timestamps were available in the evidence.</div>'
            )

    st.html('<h3 class="cv-panel-title">Recommended Defensive Actions</h3>')
    if report["recommendations"]:
        actions_html = "".join(
            f'<div class="cv-action-item">'
            f'<span class="cv-action-index">{idx:02d}</span>'
            f'<span>{html.escape(action)}</span>'
            f"</div>"
            for idx, action in enumerate(report["recommendations"], start=1)
        )
        st.html(f'<div class="cv-action-list">{actions_html}</div>')
    else:
        st.html('<div class="cv-empty-box">No specific defensive recommendations returned.</div>')

    with st.expander("Evidence Scope & Raw AI Output", key="raw_output_expander"):
        st.caption(f"Model: `{GROQ_MODEL}` | Evidence inputs: {', '.join(evidence_sources)}")
        st.code(raw_response, language="json")


def render_new_investigation_button() -> None:
    st.space("small")
    with st.container(horizontal=True, horizontal_alignment="right"):
        if st.button("New Investigation", key="new_investigation_btn"):
            st.session_state["last_report"] = None
            st.session_state["scroll_to_top"] = True
            st.rerun()


def main() -> None:
    st.set_page_config(
        page_title="CrimeVision AI — Multimodal Cyber Incident Evidence Analyzer",
        page_icon=":material/policy:",
        layout="wide",
    )
    apply_security_theme()

    if st.session_state.pop("scroll_to_top", False):
        st.html(
            """
            <script>
            const target = window.parent.document.getElementById("evidence-workspace-top")
                || document.getElementById("evidence-workspace-top");
            if (target) {
                target.scrollIntoView({ behavior: "smooth", block: "start" });
            }
            </script>
            """,
            unsafe_allow_javascript=True,
        )

    st.html(
        """
        <header class="cv-hero">
            <div class="cv-eyebrow">
                <span class="cv-eyebrow-dot"></span>
                AI-ASSISTED CYBER INVESTIGATION
            </div>
            <h1 class="cv-title">CrimeVision AI</h1>
            <p class="cv-subtitle">Multimodal Cyber Incident Evidence Analyzer</p>
        </header>
        """
    )

    st.html(
        f"""
        <div class="cv-disclaimer" role="note">
            <span class="cv-disclaimer-icon" aria-hidden="true">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <circle cx="12" cy="12" r="10"></circle>
                    <line x1="12" y1="16" x2="12" y2="12"></line>
                    <line x1="12" y1="8" x2="12.01" y2="8"></line>
                </svg>
            </span>
            <span>{html.escape(DISCLAIMER_TEXT)}</span>
        </div>
        """
    )

    api_key = load_api_key()
    if not api_key or api_key == "your_api_key_here":
        st.error(
            "Missing or placeholder GROQ_API_KEY. Create a `.env` file with `GROQ_API_KEY=your_actual_key` "
            "(see `.env.example`) and restart or rerun."
        )

    st.html('<div id="evidence-workspace-top"></div>')

    with st.container(border=True, key="evidence_workspace"):
        st.html(
            """
            <h2 class="cv-section-heading">Evidence &amp; incident context</h2>
            <p class="cv-section-caption">
                Combine an optional screenshot, security log, and incident narrative for unified AI-assisted triage.
            </p>
            """
        )

        upload_col1, upload_col2 = st.columns(2, gap="large")

        with upload_col1:
            uploaded_image = st.file_uploader(
                "Evidence Image (optional)",
                type=["png", "jpg", "jpeg", "webp"],
                help="Upload a screenshot, terminal capture, alert dashboard, or network diagram.",
                key="evidence_image_uploader",
            )
            if uploaded_image is not None:
                st.image(
                    uploaded_image,
                    caption=f"Preview: {uploaded_image.name}",
                    width="stretch",
                    alt=f"Uploaded evidence image {uploaded_image.name}",
                )

        with upload_col2:
            uploaded_log = st.file_uploader(
                "Security Log File (.txt, optional)",
                type=["txt", "log"],
                help="Upload a plain-text authentication, EDR, firewall, or system log.",
                key="security_log_uploader",
            )
            use_sample_log = False
            if uploaded_log is None and SAMPLE_LOG_PATH.exists():
                use_sample_log = st.checkbox(
                    "Use sample evidence log (sample_evidence/sample_log.txt)",
                    value=False,
                    key="use_sample_log_checkbox",
                )

        log_text, log_source = read_log_text(uploaded_log, use_sample_log)
        if log_text:
            with st.expander(f"Preview Log Input — {log_source}"):
                st.code(log_text, language="text")

        description = st.text_area(
            "Incident Description (optional)",
            placeholder=(
                "Describe what was observed (e.g., 'Night-shift alert triggered on finance workstation "
                "after unusual SSH login and outbound HTTPS-like traffic')."
            ),
            height=120,
            key="incident_description_input",
        )

    analyze_clicked = st.button(
        "Analyze Incident",
        type="primary",
        width="stretch",
        key="analyze_btn",
    )

    if analyze_clicked:
        if not api_key or api_key == "your_api_key_here":
            st.error("Cannot run analysis without a valid `GROQ_API_KEY` in `.env` or environment variables.")
            return

        image_b64 = None
        image_mime = None
        if uploaded_image is not None:
            image_b64, image_mime, image_error = encode_uploaded_image(uploaded_image)
            if image_error:
                st.error(image_error)
                return

        has_evidence = bool(image_b64 or log_text or description.strip())
        if not has_evidence:
            st.warning(
                "No evidence provided. Please upload an image, upload/select a log file, "
                "or enter an incident description before running analysis."
            )
            return

        evidence_sources = []
        if image_b64:
            evidence_sources.append(f"Image ({uploaded_image.name})")
        if log_source:
            evidence_sources.append(log_source)
        if description.strip():
            evidence_sources.append("Incident Description")

        user_content = build_user_content(description, log_text, image_b64, image_mime)

        with st.spinner(f"Analyzing evidence with Groq ({GROQ_MODEL})..."):
            try:
                raw_response = analyze_with_groq(api_key, user_content)
            except Exception as exc:
                st.error(f"Groq API request failed: {exc}")
                return

        if not raw_response.strip():
            st.error("Groq API returned an empty response. Please try again.")
            return

        parsed_report = parse_report_json(raw_response)
        st.session_state["last_report"] = {
            "parsed_report": parsed_report,
            "raw_response": raw_response,
            "evidence_sources": evidence_sources,
        }

    saved_result = st.session_state.get("last_report")
    if saved_result is not None:
        parsed_report = saved_result["parsed_report"]
        raw_response = saved_result["raw_response"]
        evidence_sources = saved_result["evidence_sources"]

        if parsed_report is not None:
            render_report(parsed_report, raw_response, evidence_sources)
        else:
            st.html(
                """
                <div class="cv-report-header">
                    <div>
                        <div class="cv-report-kicker">Investigation Output</div>
                        <h2 class="cv-report-title">Cyber-Forensic Investigation Report</h2>
                    </div>
                </div>
                """
            )
            st.warning(
                "The AI response could not be parsed as strict JSON. "
                "Showing the raw response in a readable fallback view below."
            )
            with st.expander("Fallback Investigation Output", expanded=True):
                st.markdown(raw_response)

        render_new_investigation_button()


if __name__ == "__main__":
    main()
