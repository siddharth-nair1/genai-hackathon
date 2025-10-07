import streamlit as st
from langchain_openai import ChatOpenAI
import httpx
import email
from email import policy
from email.parser import BytesParser
import extract_msg
import json
import tempfile
import re

st.set_page_config(page_title="Phishing Email Detector", layout="wide")

# --- CSS ---
st.markdown("""
<style>
body {
    background: linear-gradient(120deg, #f3e9e1 0%, #fde8e9 100%);
}
[data-testid="stSidebar"] {
    background: #21222c !important;
    color: #fff !important;
    border-top-right-radius: 20px;
    border-bottom-right-radius: 20px;
}
.sidebar-content { padding-right: 16px; }
h1, h2, h3 { font-family: 'Inter', 'Segoe UI', 'Arial', sans-serif; font-weight: 700; }
.card {
    background: #24263a;
    border-radius: 16px;
    box-shadow: 0 8px 32px 0 rgba(31,38,135,0.1);
    padding: 2.5rem 2rem;
    color: #fff;
    margin-top: 40px;
}
.stButton > button {
    border-radius: 6px !important;
    background: #444654 !important;
    color: #fff;
}
.stDownloadButton > button {
    font-weight: 600;
    border-radius: 6px!important;
    background: #21a366 !important;
    color: #fff;
}
.stMarkdown li { margin-bottom: 0.6rem; }
</style>
""", unsafe_allow_html=True)

st.markdown('<h1 style="text-align:center; margin-top: 16px;">🛡️ AI-Powered Phishing Email Detection</h1>', unsafe_allow_html=True)

with st.sidebar:
    st.markdown('<div class="sidebar-content">', unsafe_allow_html=True)
    st.header("How to Use")
    st.markdown("""
    - Upload an email file (.txt, .eml, or .msg)
    - AI analyzes for phishing risks with explanation and advice
    - View summary on screen and download detailed report
    """)
    st.markdown("---")
    st.header("Phishing Tips")
    st.markdown("""
    - Check sender address carefully
    - Hover over links to verify URL destination
    - Don't click urgent or scary messages without verifying
    - Avoid giving out personal info via email
    """)
    st.markdown('</div>', unsafe_allow_html=True)

# --- Function to verify real .msg files ---
def is_real_msg_file(file):
    pos = file.tell()
    file.seek(0)
    header = file.read(8)
    file.seek(pos)
    return header == b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'

# --- Place File Uploader Outside the Card ---
uploaded_file = st.file_uploader("Upload an email file (txt, eml, or msg)", type=["txt", "eml", "msg"])

def is_probably_email(text: str) -> bool:
    keywords = ["From:", "Subject:", "To:", "Date:"]
    return any(keyword in text for keyword in keywords) or "@" in text

def extract_email_text(file):
    if file.type == "text/plain":
        content = file.read().decode("utf-8")
        return content if is_probably_email(content) else None
    elif file.type == "message/rfc822":
        try:
            msg = BytesParser(policy=policy.default).parse(file)
            body = msg.get_body(preferencelist=('plain'))
            return body.get_content() if body else None
        except Exception:
            return None
    elif file.type == "application/vnd.ms-outlook" or file.name.endswith(".msg"):
        if is_real_msg_file(file):
            try:
                with tempfile.NamedTemporaryFile(delete=False, suffix=".msg") as tmp:
                    tmp.write(file.read())
                    tmp_path = tmp.name
                msg = extract_msg.Message(tmp_path)
                msg_message = msg.body
                return msg_message if msg_message and is_probably_email(msg_message) else None
            except:
                return None
        else:
            return None
    return None

def extract_json_from_text(text):
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        matches = re.findall(r'\{.*?\}', text, re.DOTALL)
        for match in matches:
            try:
                return json.loads(match)
            except json.JSONDecodeError:
                continue
    return None

# --- Main Logic ---
if uploaded_file:
    email_text = extract_email_text(uploaded_file)

    # If .msg file is not a valid Outlook file, show message
    if uploaded_file.name.endswith('.msg') and not is_real_msg_file(uploaded_file):
        st.warning("The uploaded .msg file is not a valid Outlook email. Please upload a proper Outlook .msg file.")
    elif not email_text:
        # fallback message for non-valid email content
        if uploaded_file.name.endswith('.msg'):
            st.warning("The uploaded .msg file is not a valid Outlook email. Please upload a proper Outlook .msg file.")
        else:
            st.warning("The attached content is not an email or not in a supported email format.")
    else:
        # --- Proceed with AI analysis ---
        with st.spinner("Analyzing email for phishing risks..."):
            client = httpx.Client(verify=False)
            llm = ChatOpenAI(
                base_url="https://genailab.tcs.in",
                model="gemini-2.5-pro",
                api_key="API_KEY",
                http_client=client,
            )
            prompt = f"""
You are a cybersecurity assistant analyzing emails for phishing.
Analyze the following email and respond ONLY with a single valid JSON object with keys:
- "risk_level": one of ["Low", "Medium", "High"]
- "suspicious_elements": a list of strings describing suspicious parts
- "analysis": detailed explanation of risks detected
- "recommended_actions": clear advice for the user
Do NOT include any text or formatting outside the JSON.
Email content:
{email_text}
"""
            response = llm.invoke(prompt)
            result_text = response.content

        # --- Parse JSON result ---
        parsed = extract_json_from_text(result_text)
        if parsed is None:
            st.error("Failed to parse AI response. Showing raw output.")
            summary_text = "Could not extract structured information."
            download_report = (
                f"--- Uploaded Email Content ---\n{email_text}\n\n"
                f"--- AI Analysis ---\n{result_text}"
            )
        else:
            # Handle recommended_actions as list or string
            recommended = parsed.get('recommended_actions', 'N/A')
            if isinstance(recommended, list):
                recommended_str = "\n  ".join(f"- {item}" for item in recommended)
            elif isinstance(recommended, str):
                lines = [line.strip() for line in recommended.split('\n') if line.strip()]
                if len(lines) > 1:
                    recommended_str = "\n  ".join(f"- {line}" for line in lines)
                else:
                    recommended_str = f"- {recommended}"
            else:
                recommended_str = "- N/A"

            # Compose summary
            summary_text = (
                f"- **Risk Level:** {parsed.get('risk_level', 'N/A')}\n\n"
                f"- **Suspicious Elements:**\n  " +
                "\n  ".join(f"- {item}" for item in parsed.get('suspicious_elements', [])) +
                "\n\n- **Recommended Actions:**\n  " +
                recommended_str
            )

            # Download report
            download_report = (
                f"--- Uploaded Email Content ---\n{email_text}\n\n"
                f"--- AI Risk Analysis Report ---\n"
                f"Risk Level: {parsed.get('risk_level', 'N/A')}\n\n"
                f"Suspicious Elements:\n" +
                "\n".join(f"- {item}" for item in parsed.get('suspicious_elements', [])) +
                f"\n\nDetailed Analysis:\n" +
                "\n".join(f"- {line.strip()}" for line in parsed.get('analysis', 'N/A').split('\n') if line.strip()) +
                f"\n\nRecommended Actions:\n" +
                recommended_str
            )

        # --- Display and download ---
        left_col, right_col = st.columns([2, 1])
        with left_col:
            st.subheader("Phishing Detection Summary")
            st.markdown(summary_text)
        with right_col:
            st.subheader("Download Detailed Report")
            st.download_button("Download Report", download_report, file_name="phishing_report.txt", mime="text/plain")
