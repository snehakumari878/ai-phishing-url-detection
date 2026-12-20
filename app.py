import os
import joblib
import pandas as pd
import streamlit as st

st.set_page_config(page_title="Phishing Risk Analyzer", layout="wide")
st.title("AI-Based Phishing URL Risk Analyzer")
st.caption("Random Forest model trained on deduplicated PhishingData.csv (30 features)")

bundle = joblib.load("rf_phishing_model.joblib")
model = bundle["model"]
features = bundle["features"]

st.sidebar.header("Feature Inputs (-1, 0, 1)")
values = {feat: st.sidebar.selectbox(feat, options=[-1, 0, 1], index=2) for feat in features}

X_input = pd.DataFrame([values])[features]
probs = model.predict_proba(X_input)[0]

phishing_risk = float(probs[0]) * 100
legit_prob = float(probs[1]) * 100

c1, c2 = st.columns(2)
c1.metric("Phishing Risk Score", f"{phishing_risk:.1f}%")
c2.metric("Legitimate Confidence", f"{legit_prob:.1f}%")

if phishing_risk >= 50:
    st.error("Verdict: High Phishing Risk (Suspicious)")
else:
    st.success("Verdict: Low Phishing Risk (Legitimate-looking)")

if os.path.exists("shap_summary.png"):
    st.subheader("Explainability (SHAP Summary)")
    st.image("shap_summary.png", use_container_width=True)

st.info("Note: Evaluates pre-extracted security signals; does not guarantee a website is safe.")