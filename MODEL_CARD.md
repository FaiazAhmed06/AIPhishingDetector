# Model Card — AIPhishingDetector

**Model type:** RandomForest binary classifier  
**Task:** Predict whether an email/URL (represented by engineered features) is **Phishing (1)** or **Legit (0)**.  
**Primary artifacts:**

- Trained model: `model/phishdetect_eml_model.pkl`
- Prepared demo data: `model/email_dataset_prepared.csv`
- App/UI: `app.py`
- Training script: `train.py`
- Dataset prep: `aiphish_prepare.py`

---

## 1) Overview

AIPhishingDetector scores each row of features that describe an email or URL. The features capture structural risk signals (e.g., suspicious URL tokens, DNS presence, simple traffic proxies, risky HTML flags). The goal is to provide a fast, local demo suitable for junior‑security portfolios and light triage experiments.

> This repo ships **no raw emails**; only feature tables are used.

---

## 2) Intended Use

- **Educational / portfolio** demonstration of feature‑based phishing detection.
- **Prototype / triage** scoring in a controlled environment via the Streamlit app.

**Out of scope**
- Production blocking, incident response, or compliance decisions.
- PII processing at scale, or long‑term automated monitoring without human review.

---

## 3) Data

- Source: a prepared CSV of engineered features (`model/email_dataset_prepared.csv`).  
- Balance: intended to contain both phishing and legit examples.  
- Privacy: no message bodies are included; only numeric/flag features are used.

> If you generate your own data, ensure it follows the same schema.

**Expected feature columns (order not required):**

```
has_ip, has_at, url_length, domain_length, count_dots, count_hyphens,
count_subdomains, https_token, prefix_suffix, dns_record, web_traffic,
domain_age, iframe, mouse_over, right_click, popup_window,
submit_to_email, sfh, abnormal_url
```

`label` (0/1) may be included for evaluation but is not required for app predictions.

---

## 4) Training & Evaluation

- **Algorithm:** `sklearn.ensemble.RandomForestClassifier`  
- **Default settings:** see `train.py` (200 trees, fixed random seed, `n_jobs=-1`)  
- **Split:** stratified train/test (default 80/20) inside `train.py`

**Illustrative results** (will vary with your data/prep):
- A sample run on the demo CSV achieved ~**0.99 accuracy** on the held‑out split (see CLI output from `train.py`).
- Inspect confusion matrix and feature importances saved to `reports/` when training.

**Repro steps**
```bash
python aiphish_prepare.py     # normalize raw → model/email_dataset_prepared.csv
python train.py               # trains and writes model/phishdetect_eml_model.pkl
streamlit run app.py          # interactive scoring & charts
```

---

## 5) Model Inputs & Outputs

**Input:** a Pandas DataFrame (or CSV uploaded in the app) with the features above.  
**Output:**

- `phish_prob` — model probability for class 1 (phishing)
- `Prediction` — 0 (Legit) or 1 (Phishing) after applying a **threshold**
- Optional: original `label` for evaluation, if present in the upload

**Threshold:** set interactively in the app (default 0.50).  
- Raise it to reduce false positives.  
- Lower it to catch more phishing, at the risk of more false positives.

---

## 6) Limitations & Risks

- **No deep content/NLP**: relies on surface/structural features; sophisticated lures may evade.  
- **Feature drift**: DNS/web‑traffic signals can change; re‑evaluate periodically.  
- **Bias / representativeness**: performance depends on your dataset’s coverage and quality.  
- **Explainability**: RandomForest feature importances are global, not per‑example attributions.

**Mitigations**
- Keep **humans in the loop**; treat scores as triage signals.  
- Re‑train with updated data; monitor confusion matrix over time.  
- Use additional defenses (attachments/URL sandboxing, header auth checks, etc.).

---

## 7) Security & Privacy Considerations

- App runs locally; do not upload sensitive emails to public instances.  
- Do not commit secrets/tokens. Keep any API keys in environment variables.  
- Log access and predictions responsibly if you extend this into workflows.

---

## 8) Maintenance & Versioning

- **Model artifact:** `model/phishdetect_eml_model.pkl`  
- **Prepared data:** `model/email_dataset_prepared.csv`  
- **Semantic versioning (suggested):** bump when changing features, training code, or thresholds.
- Keep a simple CHANGELOG in the repo root if you iterate.

---

## 9) Responsible Use Summary

AIPhishingDetector is a **demo**. It can help highlight risky patterns quickly, but it is not a replacement for security operations. Combine with authentication checks (SPF/DKIM/DMARC), sandboxing, and user education.

**Contact:** see `SECURITY.md` or open an issue.
