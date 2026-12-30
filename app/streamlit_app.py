from pathlib import Path
import re

import joblib
import streamlit as st

MODEL_PATH = Path(__file__).resolve().parents[1] / "models" / "sms_spam_pipeline.joblib"

st.set_page_config(
    page_title="SpamGuard AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

st.markdown(
    """
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');
        :root {
            --ink: #172033;
            --muted: #667085;
            --primary: #6956e8;
            --primary-dark: #5441d5;
            --surface: #ffffff;
            --canvas: #f6f7fb;
            --border: #e7e9f2;
        }
        html, body, [class*="css"] { font-family: 'Inter', sans-serif; }
        .stApp { background: var(--canvas); color: var(--ink); }
        [data-testid="stHeader"] { background: transparent; }
        [data-testid="stMainBlockContainer"] {
            max-width: 1180px;
            padding-top: 2.2rem;
            padding-bottom: 3rem;
        }
        .hero {
            position: relative;
            overflow: hidden;
            border-radius: 22px;
            padding: 2.2rem 2.4rem;
            color: white;
            background: linear-gradient(125deg, #5f50dc 0%, #7766ef 58%, #4f46c8 100%);
            box-shadow: 0 18px 45px rgba(83, 67, 200, .22);
        }
        .hero:after {
            content: "";
            position: absolute;
            width: 240px;
            height: 240px;
            right: -55px;
            top: -95px;
            border-radius: 50%;
            background: rgba(255,255,255,.10);
        }
        .hero h1 { margin: 0 0 .45rem; font-size: 2.15rem; line-height: 1.15; }
        .hero p { margin: 0; color: #e9e7ff; max-width: 660px; line-height: 1.6; }
        .badge {
            display: inline-flex;
            align-items: center;
            gap: .45rem;
            padding: .35rem .7rem;
            margin-bottom: .9rem;
            border-radius: 999px;
            background: rgba(255,255,255,.16);
            color: #fff;
            font-size: .76rem;
            font-weight: 600;
            letter-spacing: .02em;
        }
        .card {
            border: 1px solid var(--border);
            border-radius: 18px;
            background: var(--surface);
            padding: 1.35rem;
            box-shadow: 0 8px 24px rgba(23,32,51,.045);
        }
        .section-title { margin: 0 0 .25rem; font-size: 1.12rem; font-weight: 700; }
        .section-copy { margin: 0 0 1rem; color: var(--muted); font-size: .88rem; }
        .metric-card {
            border: 1px solid var(--border);
            border-radius: 16px;
            background: white;
            padding: 1.05rem;
        }
        .metric-label { color: var(--muted); font-size: .76rem; font-weight: 600; }
        .metric-value { color: var(--ink); font-size: 1.45rem; font-weight: 700; margin-top: .2rem; }
        .result-safe, .result-risk {
            border-radius: 18px;
            padding: 1.25rem 1.35rem;
            margin-top: .5rem;
        }
        .result-safe { background: #ecfdf3; border: 1px solid #a9ecc5; color: #087443; }
        .result-risk { background: #fff1f1; border: 1px solid #ffc7c7; color: #b42318; }
        .result-safe h2, .result-risk h2 { margin: 0 0 .25rem; font-size: 1.35rem; }
        .result-safe p, .result-risk p { margin: 0; opacity: .82; }
        [data-testid="stTextInput"] input,
        [data-testid="stTextArea"] textarea,
        [data-testid="stSelectbox"] > div > div {
            border-radius: 12px;
        }
        [data-testid="stForm"] {
            border: 1px solid var(--border);
            border-radius: 18px;
            background: white;
            padding: 1.35rem;
            box-shadow: 0 8px 24px rgba(23,32,51,.045);
        }
        [data-testid="stButton"] button {
            border: 0;
            border-radius: 11px;
            background: var(--primary);
            color: white;
            font-weight: 600;
            padding: .55rem 1.1rem;
        }
        [data-testid="stButton"] button:hover {
            background: var(--primary-dark);
            color: white;
        }
        [data-testid="stSidebar"] { background: white; }
        .small-note { color: var(--muted); font-size: .78rem; line-height: 1.55; }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_resource
def load_model():
    if not MODEL_PATH.exists():
        return None
    return joblib.load(MODEL_PATH)


model = load_model()
credential_terms = [
    "password",
    "otp",
    "verify account",
    "bank login",
    "confirm identity",
    "click link",
    "urgent",
    "won",
    "free prize",
]

st.markdown(
    """
    <div class="hero">
        <div class="badge">🛡️ AI-POWERED MESSAGE CHECK</div>
        <h1>Know before you trust</h1>
        <p>Analyze SMS and email content for common spam patterns and suspicious indicators, with clear, instant results.</p>
    </div>
    """,
    unsafe_allow_html=True,
)

st.write("")
status_text = "Model ready" if model is not None else "Model unavailable"
status_color = "#087443" if model is not None else "#b42318"
st.markdown(
    f'<span style="color:{status_color};font-size:.8rem;font-weight:600;">● {status_text}</span>',
    unsafe_allow_html=True,
)

st.write("")
left, right = st.columns([1.55, 1], gap="large")

with left:
    st.markdown('<h2 class="section-title">Analyze a message</h2>', unsafe_allow_html=True)
    st.markdown(
        '<p class="section-copy">Paste the content you want to review. Personal data is not required.</p>',
        unsafe_allow_html=True,
    )

    with st.form("analysis_form", clear_on_submit=False):
        channel = st.selectbox("Message channel", ["SMS", "Email"])
        sender = st.text_input(
            "Sender / from address",
            placeholder="Example: sender@example.com",
        )
        subject = st.text_input(
            "Subject",
            placeholder="Email subject (optional for SMS)",
            disabled=channel == "SMS",
        )
        message = st.text_area(
            "Message content",
            placeholder="Paste the message here...",
            height=190,
        )
        attachment = st.checkbox("Message mentions or contains an attachment")
        analyze = st.form_submit_button(
            "Analyze message",
            use_container_width=True,
            disabled=model is None,
        )

    if analyze:
        if not message.strip():
            st.warning("Enter a message before analyzing.")
        else:
            risk_text = " ".join([sender, subject, message]).lower()
            url_count = len(re.findall(r"https?://|www\.", risk_text))
            risk_hits = [term for term in credential_terms if term in risk_text]
            prediction = str(model.predict([message])[0]).lower()
            label = "Spam" if prediction == "spam" else "Ham"
            st.session_state["latest_result"] = {
                "label": label,
                "url_count": url_count,
                "risk_hits": risk_hits,
                "attachment": attachment,
                "channel": channel,
            }

with right:
    st.markdown('<h2 class="section-title">Analysis result</h2>', unsafe_allow_html=True)
    st.markdown(
        '<p class="section-copy">Your result and security indicators appear here.</p>',
        unsafe_allow_html=True,
    )

    result = st.session_state.get("latest_result")
    if result is None:
        st.markdown(
            """
            <div class="card">
                <div style="font-size:1.7rem;margin-bottom:.55rem;">🔎</div>
                <div style="font-weight:700;margin-bottom:.35rem;">Ready when you are</div>
                <div class="small-note">Submit a message to see its classification and risk indicators.</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    else:
        label = result["label"]
        if label == "Spam":
            st.markdown(
                """
                <div class="result-risk">
                    <h2>⚠️ Likely spam</h2>
                    <p>Review the message carefully before replying or clicking any links.</p>
                </div>
                """,
                unsafe_allow_html=True,
            )
        else:
            st.markdown(
                """
                <div class="result-safe">
                    <h2>✅ Likely legitimate</h2>
                    <p>This message resembles the ham examples used by the model.</p>
                </div>
                """,
                unsafe_allow_html=True,
            )

        st.write("")
        indicator_left, indicator_right = st.columns(2)
        with indicator_left:
            st.markdown(
                f'<div class="metric-card"><div class="metric-label">URLs FOUND</div><div class="metric-value">{result["url_count"]}</div></div>',
                unsafe_allow_html=True,
            )
        with indicator_right:
            st.markdown(
                f'<div class="metric-card"><div class="metric-label">ATTACHMENT</div><div class="metric-value">{"Yes" if result["attachment"] else "No"}</div></div>',
                unsafe_allow_html=True,
            )

        st.write("")
        risk_hits = result["risk_hits"]
        st.markdown(
            f'<div class="card"><div style="font-weight:700;margin-bottom:.45rem;">Suspicious terms</div>'
            f'<div class="small-note">{" • ".join(risk_hits) if risk_hits else "No common suspicious terms detected."}</div></div>',
            unsafe_allow_html=True,
        )

st.write("")
with st.expander("About this detector"):
    st.markdown(
        """
        - The saved model is trained on SMS messages and predicts **ham** or **spam**.
        - Email fields, URLs, attachments, and phishing are shown for context; they are
          not all learned model features.
        - This tool is a baseline and should not replace careful human judgment.
        """
    )

if model is None:
    st.error(
        "The trained model is unavailable. Run the notebook's final cell to save "
        "`sms_spam_pipeline.joblib` in the models directory."
    )
