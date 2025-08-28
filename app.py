# app.py
# -----------------------------
# AIPhishingdetector – simple app to score emails/URLs for phishing.
# Upload a CSV of features (same columns used during training).
# The app loads a saved model and shows probabilities, labels, and charts.
# -----------------------------

import os
import joblib
import pandas as pd
import numpy as np
import streamlit as st
import matplotlib.pyplot as plt

# -----------------------------
# Page config & small styling
# -----------------------------
st.set_page_config(page_title="AIPhishingdetector", page_icon="🔐", layout="wide")

# Small CSS to make cards look nicer
st.markdown(
    """
    <style>
      .small { font-size:0.9rem; color:#8b8b8b; }
      .metric-card {
        padding: 14px 16px; border-radius: 14px; background: #111418;
        border: 1px solid rgba(250,250,250,0.07);
      }
      .section-card {
        padding: 16px 18px; border-radius: 16px; background: #0e1117;
        border: 1px solid rgba(250,250,250,0.06);
      }
    </style>
    """,
    unsafe_allow_html=True,
)

st.title("AIPhishingdetector — Email/URL Phishing Detector")
st.caption("Upload a CSV with the same features used to train the model. The app aligns your columns and predicts phishing vs. legit.")

# -----------------------------
# Load the trained model from /model
# -----------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "model", "phishdetect_eml_model.pkl")

@st.cache_resource(show_spinner=False)
def load_model(path: str):
    """Load and cache the trained model so we don't reload it each time."""
    return joblib.load(path)

try:
    model = load_model(MODEL_PATH)
except Exception as e:
    st.error(f"Could not load model from `{MODEL_PATH}`.")
    st.exception(e)
    st.stop()

# Default list of features the model expects (used if model doesn't carry names)
DEFAULT_EXPECTED = [
    "has_ip","has_at","url_length","domain_length","count_dots","count_hyphens",
    "count_subdomains","https_token","prefix_suffix","dns_record","web_traffic",
    "domain_age","iframe","mouse_over","right_click","popup_window",
    "submit_to_email","sfh","abnormal_url"
]
EXPECTED = list(getattr(model, "feature_names_in_", DEFAULT_EXPECTED))

# -----------------------------
# Sidebar: decision threshold
# -----------------------------
with st.sidebar:
    st.header("⚙️ Settings")
    # If probability >= threshold -> classify as phishing (1)
    th = st.slider("Decision threshold for phishing (class=1)", 0.00, 1.00, 0.50, 0.01)
    st.caption(
        "Predict **phish** if `P(class=1) ≥ threshold`.\n\n"
        "Raise to reduce false positives; lower to catch more phishing."
    )

# -----------------------------
# Upload CSV file
# -----------------------------
uploaded_file = st.file_uploader("📎 Upload CSV (same schema as training)", type=["csv"])
if uploaded_file is None:
    # Simple, direct instruction (replacing the old 'try uploading...' line)
    st.info("Upload `model/email_dataset_prepared.csv` to test the app.")
    st.stop()

# Try to read the uploaded CSV
try:
    df_raw = pd.read_csv(uploaded_file)
except Exception as e:
    st.error("Failed to read CSV.")
    st.exception(e)
    st.stop()

# -----------------------------
# Normalize the CSV to match the model's columns
# -----------------------------
df = df_raw.copy()

# Remove any label/target column if it exists (we only want features)
for lab in ("label", "Label", "target", "Target", "Result"):
    if lab in df.columns:
        df.drop(columns=[lab], inplace=True)

# Add any missing expected columns and fill them with 0
missing = [c for c in EXPECTED if c not in df.columns]
for c in missing:
    df[c] = 0

# Warn the user about extra columns the model does not use
extra = [c for c in df.columns if c not in EXPECTED]
if extra:
    st.info(f"Ignoring extra columns not used by the model: {extra}")

# Reorder to the exact order the model expects
try:
    df = df[EXPECTED]
except Exception as e:
    st.error("Could not align columns to the model's expected schema.")
    with st.expander("Model expects columns (in order)"):
        st.write(EXPECTED)
    with st.expander("Your CSV columns"):
        st.write(list(df_raw.columns))
    st.stop()

# Make sure everything is numeric (non-numeric becomes 0)
for c in EXPECTED:
    df[c] = pd.to_numeric(df[c], errors="coerce").fillna(0)

# -----------------------------
# Make predictions
# -----------------------------
try:
    # If the model has predict_proba, use it to get phishing probability
    proba = model.predict_proba(df) if hasattr(model, "predict_proba") else None
    if proba is not None:
        phish_prob = proba[:, 1]                 # probability of class=1 (phishing)
        preds = (phish_prob >= th).astype(int)   # apply threshold to get final label
    else:
        preds = model.predict(df)
        phish_prob = np.zeros(len(preds), dtype=float)  # fallback when proba not available
except Exception as e:
    st.error("Prediction failed.")
    st.exception(e)
    st.stop()

# Build the table we will show and allow to download
out = df_raw.copy()
out["phish_prob"] = np.round(phish_prob, 4)
out["Prediction"] = preds
out["Label"] = out["Prediction"].map({0: "Legit", 1: "Phishing"})

# -----------------------------
# KPI cards (quick summary)
# -----------------------------
total = len(out)
phish_cnt = int((out["Prediction"] == 1).sum())
legit_cnt = int((out["Prediction"] == 0).sum())
phish_pct = (phish_cnt / total * 100.0) if total else 0.0

c1, c2, c3, c4 = st.columns(4)
with c1:
    st.markdown('<div class="metric-card">', unsafe_allow_html=True)
    st.metric("Total rows", f"{total:,}")
    st.markdown('</div>', unsafe_allow_html=True)
with c2:
    st.markdown('<div class="metric-card">', unsafe_allow_html=True)
    st.metric("Phishing (count)", f"{phish_cnt:,}")
    st.markdown('</div>', unsafe_allow_html=True)
with c3:
    st.markdown('<div class="metric-card">', unsafe_allow_html=True)
    st.metric("Legit (count)", f"{legit_cnt:,}")
    st.markdown('</div>', unsafe_allow_html=True)
with c4:
    st.markdown('<div class="metric-card">', unsafe_allow_html=True)
    st.metric("Phishing (%)", f"{phish_pct:.1f}%")
    st.markdown('</div>', unsafe_allow_html=True)

st.success("✅ Prediction complete.")

# -----------------------------
# Charts: probability histogram + class bar chart
# -----------------------------
left, right = st.columns([1, 1])

with left:
    st.markdown("#### Distribution of phishing probability")
    fig, ax = plt.subplots()
    ax.hist(out["phish_prob"], bins=20)
    ax.axvline(th, linestyle="--")  # show your chosen threshold
    ax.set_xlabel("P(class=1) = phishing probability")
    ax.set_ylabel("Count")
    ax.set_title("Histogram of predicted phishing probability")
    st.pyplot(fig, clear_figure=True)

with right:
    st.markdown("#### Class breakdown")
    counts = out["Label"].value_counts().reindex(["Legit", "Phishing"]).fillna(0)
    fig2, ax2 = plt.subplots()
    ax2.bar(counts.index, counts.values)
    ax2.set_ylabel("Count")
    ax2.set_title("Predicted classes")
    st.pyplot(fig2, clear_figure=True)

# -----------------------------
# Table: top suspicious rows
# -----------------------------
st.markdown("#### 🔎 Top suspicious (highest phishing probability)")
top_n = min(20, total)
st.dataframe(
    out.sort_values("phish_prob", ascending=False).head(top_n),
    use_container_width=True
)

# -----------------------------
# Preview + Download results
# -----------------------------
with st.expander("Preview data (first 25 rows)"):
    st.dataframe(out.head(25), use_container_width=True)

csv_bytes = out.to_csv(index=False).encode("utf-8")
st.download_button(
    "⬇️ Download predictions as CSV",
    data=csv_bytes,
    file_name="predictions.csv",
    mime="text/csv",
)

# Small legend to remind users what columns mean
st.markdown(
    "<p class='small'>Legend: <b>Prediction</b> 0=Legit, 1=Phishing. "
    "<b>phish_prob</b> is the model’s probability that a row is phishing. "
    "The threshold slider (left) controls the decision boundary.</p>",
    unsafe_allow_html=True,
)
