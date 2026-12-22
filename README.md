# AI-Based Phishing URL Risk Analyzer

An interactive machine learning and URL-inspection web application built with **Python**, **Scikit-learn**, **SHAP**, and **Streamlit** to detect phishing risk and explain model predictions.

**Live App:** [ai-phishing-url-detection.streamlit.app](https://ai-phishing-url-detection.streamlit.app/)

---

## Key Highlights

- **Data Leakage Prevention:** Removed 5,206 duplicate entries from the original 11,055-row `PhishingData.csv` dataset, training and evaluating strictly on **5,849 unique records** across 30 phishing features.
- **Model Benchmarking:** Compared Logistic Regression, Decision Tree, and Random Forest classifiers, selecting **Random Forest (94.27% test accuracy)** for deployment.
- **Explainable AI (SHAP):** Integrated SHAP feature-importance analysis highlighting top phishing indicators such as `SSLfinal_State`, `URL_of_Anchor`, and `Prefix_Suffix`.
- **Interactive Decision Threshold:** Added a dynamic risk threshold slider (`10%–90%`) to demonstrate security trade-offs between recall (catching phishing URLs) and false positives.
- **Raw URL Signal Inspector:** Built a sanitized URL parser tab that extracts lexical and protocol indicators (HTTPS usage, URL length, `@` symbol, IPv4 host detection, subdomain count, domain hyphens, and double-slash redirects) independently of the 30-feature tabular model.

---

## Model Comparison (Deduplicated Test Set)

| Model | Test Accuracy | Notes |
| :--- | :---: | :--- |
| **Random Forest (Deployed)** | **94.27%** | Best overall performance; top features: `SSLfinal_State`, `URL_of_Anchor` |
| Decision Tree | 91.71% | Single-tree baseline |
| Logistic Regression | 91.28% | Linear baseline |

---

## Application Architecture

1. **Risk Analyzer & SHAP:** Evaluates 30 structured URL/domain features (`-1`, `0`, `1`), computes phishing risk probability against an adjustable alert threshold, and displays the SHAP summary explanation.
2. **Model Metrics:** Presents held-out deduplicated accuracy benchmarks and explains threshold sensitivity in security workflows.
3. **Raw URL Inspector:** Sanitizes pasted URLs (handling Markdown links and brackets) and computes a rule-based lexical/protocol heuristic risk score.

---

## Project Structure

```text
├── app.py                     # Multi-tab Streamlit application
├── phishing_url_day1.ipynb    # Deduplication, training, evaluation & SHAP notebook
├── rf_phishing_model.joblib   # Serialized Random Forest model bundle
├── shap_summary.png           # SHAP global feature importance visualization
├── requirements.txt           # Pinned Python dependencies for cloud deployment
└── README.md                  # Project documentation
