# AI-Based Phishing URL Risk Analyzer

Machine learning project for phishing risk scoring using deduplicated `PhishingData.csv` (5,849 unique rows out of 11,055; 30 pre-extracted features), SHAP explainability, and an interactive Streamlit dashboard.

## Model Comparison (Deduplicated Test Set)
- Random Forest: 94.27% accuracy
- Decision Tree: 91.71% accuracy
- Logistic Regression: 91.28% accuracy

## Run Locally
```bash
pip install -r requirements.txt
streamlit run app.py
Limitation
Uses pre-extracted security features rather than raw URL text, so predictions do not guarantee a website is safe.