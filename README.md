# AIPhishingDetector — Email/URL Risk Analyzer 

**AIPhishingDetector** is a fast, one‑command demo that predicts **Phishing (1)** vs **Legit (0)** from engineered features and shows clear, recruiter‑friendly visuals. Upload a CSV of features → get probability scores, class labels, a threshold slider, and downloadable results.

<p>
  <img src="assets/Screenshot 2025-08-27 031512.png" width="49%"/>
  <img src="assets/Screenshot 2025-08-27 031626.png" width="49%"/>
  <br><em>Threshold 0% (left & right)</em>
</p>
<p>
  <img src="assets/Screenshot 2025-08-27 031550.png" width="49%"/>
  <img src="assets/Screenshot 2025-08-27 031641.png" width="49%"/>
  <br><em>Threshold 50% (left & right)</em>
</p>
<p>
  <img src="assets/Screenshot 2025-08-27 031605.png" width="49%"/>
  <img src="assets/Screenshot 2025-08-27 031654.png" width="49%"/>
  <br><em>Threshold 1% (left & right)</em>
</p>
<p>
  <img src="assets/Screenshot 2025-08-27 031733.png" width="49%"/>
  <img src="assets/Screenshot 2025-08-27 031750.png" width="49%"/>
  <br><em>Threshold 1% (left & right)</em>
</p>

---

## What it does

- **Scores each row** (email/URL feature set) with a trained **RandomForest** model.
- Shows **phishing probability** and **class label** per row (threshold adjustable).
- Visualizes results with:
  - KPI cards: **total rows, phishing count, phishing %**
  - **Histogram** of phishing probabilities (with your decision threshold)
  - **Class breakdown** bar chart
  - **Top suspicious rows** (sorted by highest phishing probability)
- Lets you **download predictions as CSV** for sharing or analysis.

**Runs fully local** — nothing leaves your machine.

---

## Quickstart

### Windows (PowerShell / CMD)
```bat
py -3 -m venv .venv
.\.venv\Scriptsactivate
pip install -r requirements.txt
streamlit run app.py
```

### macOS / Linux
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

Open the link Streamlit prints (e.g., http://localhost:8501), then upload:

- `model/email_dataset_prepared.csv` (full demo dataset), or  
- `samples/mini_demo.csv` (tiny 2‑row demo).

---

## Input format (CSV schema)

Each row represents one email/URL’s engineered features. The model expects these columns (the app will **ignore extra columns** and will warn if any are missing):

```csv
has_at,url_length,domain_length,count_dots,count_hyphens,count_subdomains,https_token,prefix_suffix,dns_record,web_traffic,domain_age,iframe,mouse_over,right_click,popup_window,submit_to_email,sfh,abnormal_url,label
```

- Values are numeric flags or small integers (0/1 for most).
- `label` is optional in uploads (0 = legit, 1 = phishing). If present, the app shows it for reference and still computes predictions.

> A tiny example is included in `samples/mini_demo.csv`.

---

## Using the app

1. **Upload CSV** with the features above (columns can be in any order).  
   For a quick demo, upload **`model/email_dataset_prepared.csv`**.
2. **Adjust the threshold** (left sidebar).  
   - Predict **phishing** if `P(class=1) ≥ threshold`.  
   - Raise threshold to reduce false positives; lower it to catch more phishing.
3. Review:
   - **KPI cards** (totals, phishing count, phishing %)
   - **Histogram** of probabilities + your threshold line
   - **Class breakdown** (Legit vs Phishing counts)
   - **Top suspicious** rows table (sorted by `phish_prob`)
4. **Download predictions** as CSV.  
   The file includes your original columns plus:
   - `phish_prob` — model probability of class 1 (phishing)
   - `Prediction` — 0 (Legit) or 1 (Phishing) based on the threshold  
   - `Label` — only if your input included a ground‑truth label

---

## How it works (short version)

- The app loads a pretrained **RandomForest** model (`model/phishdetect_eml_model.pkl`) and aligns input columns to the model’s training schema.
- Features capture structural risk indicators such as:
  - URL structure (length, dots, hyphens, subdomains, `@`, misleading HTTPS tokens, prefix/suffix)
  - Basic DNS/web‑traffic proxies
  - Risky HTML behavior flags (iframe, popup, right‑click disabled, submit‑to‑email, etc.)
- You can change the decision **threshold** to trade off **false positives** vs **missed phish**.

See **MODEL_CARD.md** for intended use, limitations, and safety notes.

---

## Project layout

```
PhishDetectAI/
  app.py                        # Streamlit UI
  aiphish_prepare.py            # normalize raw CSV → email_dataset_prepared.csv
  train.py                      # trains and saves the model
  requirements.txt              # deps for one-command setup
  README.md
  SECURITY.md
  MODEL_CARD.md
  LICENSE
  model/
    phishdetect_eml_model.pkl   # trained model
    email_dataset_prepared.csv  # demo dataset (can upload directly)
  samples/
    mini_demo.csv               # tiny 2-row demo
  assets/
    screenshot-1.png
    screenshot-2.png
    screenshot-3.png
    screenshot-4.png
    screenshot-5.png
    screenshot-6.png
    demo.gif                    # (optional)
  .github/
    workflows/ci.yml            # (optional) smoke test CI
```

---

## Retraining (optional)

If you want to experiment with the model:

```bash
# (venv active)
python aiphish_prepare.py   # normalizes model/email_dataset.csv → model/email_dataset_prepared.csv
python train.py             # trains and writes model/phishdetect_eml_model.pkl + reports/
```

Make sure your training CSV contains the same feature columns the app expects.

---

## CI (optional but included)

If you keep the provided workflow, `.github/workflows/ci.yml` runs a **smoke test** on each push:
- installs deps,
- loads `phishdetect_eml_model.pkl`,
- scores a few rows from `email_dataset_prepared.csv`.

This proves the repo is runnable in minutes.

---

## Security & privacy

- The app runs locally; do not upload confidential data to public demos.
- No secrets are committed; keep keys/tokens in environment variables.
- Predictions can be wrong (both false positives and false negatives).  
  Keep humans‑in‑the‑loop for real workflows. See **SECURITY.md**.

---

## Limitations

- No deep NLP/body analysis; relies on static, engineered features.
- May miss novel evasion techniques; some features can drift over time.
- Threshold choice critically impacts errors (FP/FN).

---

## Troubleshooting

- **`ModuleNotFoundError`** → activate your venv and `pip install -r requirements.txt`.
- **Port already in use** → `streamlit run app.py --server.port 8502`
- **Weird cache behavior** → delete `.streamlit/` and restart the app.
- **Reset env** → delete `.venv/`, recreate it, reinstall deps.

---

## License

MIT — see **LICENSE**.

---

## Contact

Questions or issues? See **SECURITY.md** or open an issue.
