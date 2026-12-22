import os
import re
from urllib.parse import urlparse

import joblib
import pandas as pd
import streamlit as st

st.set_page_config(page_title="Phishing Risk Analyzer", layout="wide")
st.title("AI-Based Phishing URL Risk Analyzer")
st.caption("Random Forest model on deduplicated PhishingData.csv (30 features)")

@st.cache_resource
def load_bundle():
    return joblib.load("rf_phishing_model.joblib")

bundle = load_bundle()
model = bundle["model"]
features = bundle["features"]

def inspect_raw_url(raw_url: str) -> dict:
    # Handle markdown links like [url](url), brackets, or quotes
    md_match = re.search(r"\]\((https?://[^)\s]+)\)", raw_url)
    url = md_match.group(1) if md_match else raw_url.strip().strip("<>\"'")
    if url.startswith("[") and "](" in url and url.endswith(")"):
        url = url.split("](", 1)[1][:-1].strip()

    parsed = urlparse(url if "://" in url else "http://" + url)
    host = (parsed.hostname or "").lower()
    has_ip = bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host))
    parts = [p for p in host.split(".") if p]
    subdomains = max(len(parts) - 2, 0) if len(parts) >= 2 else 0

    scheme_end = url.find("://")
    after_scheme = url[scheme_end + 3 :] if scheme_end != -1 else url
    has_double_slash_redirect = "//" in after_scheme

    signals = {
        "HTTPS_Used": parsed.scheme.lower() == "https",
        "URL_Length": len(url),
        "Has_At_Symbol (@)": "@" in url,
        "Has_IP_Address": has_ip,
        "Subdomain_Count": subdomains,
        "Has_Hyphen_In_Domain": "-" in host,
        "Double_Slash_Redirect": has_double_slash_redirect,
    }

    risk = 0
    if not signals["HTTPS_Used"]:
        risk += 25
    if signals["Has_At_Symbol (@)"]:
        risk += 25
    if signals["Has_IP_Address"]:
        risk += 25
    if signals["URL_Length"] >= 75:
        risk += 15
    if signals["Subdomain_Count"] >= 3:
        risk += 10
    if signals["Has_Hyphen_In_Domain"]:
        risk += 10
    if signals["Double_Slash_Redirect"]:
        risk += 15

    signals["Heuristic_Risk_Score (%)"] = min(risk, 100)
    return signals

tab1, tab2, tab3 = st.tabs(["Risk Analyzer & SHAP", "Model Metrics", "Raw URL Inspector"])

with tab1:
    st.sidebar.header("Feature Inputs (-1, 0, 1)")
    values = {f: st.sidebar.selectbox(f, options=[-1, 0, 1], index=2) for f in features}
    threshold = st.slider("Risk Threshold (%)", min_value=10, max_value=90, value=50, step=5) / 100.0

    X_input = pd.DataFrame([values])[features]
    probs = model.predict_proba(X_input)[0]
    phishing_risk = float(probs[0])
    legit_prob = float(probs[1])

    c1, c2, c3 = st.columns(3)
    c1.metric("Phishing Risk Score", f"{phishing_risk * 100:.1f}%")
    c2.metric("Legitimate Confidence", f"{legit_prob * 100:.1f}%")
    c3.metric("Alert Threshold", f"{threshold * 100:.0f}%")

    if phishing_risk >= threshold:
        st.error(f"Verdict: High Phishing Risk (>= {threshold*100:.0f}% threshold)")
    else:
        st.success(f"Verdict: Low Phishing Risk (< {threshold*100:.0f}% threshold)")

    if os.path.exists("shap_summary.png"):
        st.subheader("Explainability (SHAP Summary)")
        st.image("shap_summary.png", use_container_width=True)

with tab2:
    st.subheader("Model Comparison (Deduplicated Test Set: 5,849 Unique Records)")
    metrics_df = pd.DataFrame([
        {"Model": "Random Forest (Deployed)", "Test Accuracy": "94.27%", "Notes": "Best accuracy; top signals: SSLfinal_State, URL_of_Anchor"},
        {"Model": "Decision Tree", "Test Accuracy": "91.71%", "Notes": "Single tree baseline"},
        {"Model": "Logistic Regression", "Test Accuracy": "91.28%", "Notes": "Linear baseline"},
    ])
    st.table(metrics_df)
    st.info(
        "Why threshold matters in security: Lowering the threshold catches more phishing URLs "
        "(higher recall, fewer false negatives) at the cost of more false alarms."
    )

with tab3:
    st.subheader("Raw URL Signal Inspector")
    raw_url = st.text_input("Paste any URL to check basic signals", placeholder="http://192.168.1.1/login@bank-verify")
    if raw_url:
        result = inspect_raw_url(raw_url)
        st.metric("Heuristic URL Risk Score", f"{result['Heuristic_Risk_Score (%)']}%")
        st.json(result)
        st.caption("Note: This tab checks rule-based URL signals; the Random Forest model in Tab 1 uses the 30 pre-extracted features.")
