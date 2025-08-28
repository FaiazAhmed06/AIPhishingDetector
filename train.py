# train.py
# -----------------------------
# AIPhishingdetector — Train a RandomForest model on a prepared CSV.
# - Reads model/email_dataset_prepared.csv (must include a 'label' column)
# - Aligns features to the same schema the Streamlit app expects
# - Trains, evaluates, saves charts and the model
# -----------------------------

import os
import joblib
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score, confusion_matrix

# =========================
# Config
# =========================
DATASET_PATH = "model/email_dataset_prepared.csv"   # <- upload this in the app
MODEL_PATH   = "model/phishdetect_eml_model.pkl"
REPORTS_DIR  = "reports"
SCHEMA_OUT   = "model/feature_schema.txt"
METRICS_OUT  = os.path.join(REPORTS_DIR, "metrics.txt")

os.makedirs(REPORTS_DIR, exist_ok=True)

# Same expected feature list as the app
EXPECTED = [
    "has_ip","has_at","url_length","domain_length","count_dots","count_hyphens",
    "count_subdomains","https_token","prefix_suffix","dns_record","web_traffic",
    "domain_age","iframe","mouse_over","right_click","popup_window",
    "submit_to_email","sfh","abnormal_url"
]

# =========================
# Load data
# =========================
print(f"[+] Loading dataset from {DATASET_PATH}")
df = pd.read_csv(DATASET_PATH)

if "label" not in df.columns:
    raise ValueError("The dataset must contain a 'label' column (0=legit, 1=phishing).")

# Drop any columns we don't use (but keep a copy of raw columns for info)
raw_columns = list(df.columns)

# Make a working copy and remove label for feature processing
features_df = df.drop(columns=["label"]).copy()

# Add any missing expected columns and fill with 0
missing = [c for c in EXPECTED if c not in features_df.columns]
for c in missing:
    features_df[c] = 0

# Warn about extra columns (not used by the model)
extra = [c for c in features_df.columns if c not in EXPECTED]
if extra:
    print(f"[i] Ignoring extra columns not used by the model: {extra}")

# Reorder columns to the expected schema
features_df = features_df[EXPECTED]

# Ensure all features are numeric
for c in EXPECTED:
    features_df[c] = pd.to_numeric(features_df[c], errors="coerce").fillna(0)

X = features_df.astype(float)
y = pd.to_numeric(df["label"], errors="coerce").fillna(0).astype(int)

print(f"[i] Final feature shape: {X.shape}. Positives (phish=1): {int((y==1).sum())}, Negatives (0): {int((y==0).sum())}")

# =========================
# Train / test split
# =========================
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)
print(f"[i] Training samples: {len(X_train):,}, Testing samples: {len(X_test):,}")

# =========================
# Train model
# =========================
# class_weight='balanced' helps if your dataset is imbalanced
model = RandomForestClassifier(
    n_estimators=200,
    random_state=42,
    n_jobs=-1,
    class_weight="balanced"
)
model.fit(X_train, y_train)

# =========================
# Evaluate
# =========================
y_pred = model.predict(X_test)
acc = accuracy_score(y_test, y_pred)

print("\n=== Classification Report ===")
report_text = classification_report(y_test, y_pred, digits=4)
print(report_text)
print(f"Accuracy: {acc:.4f}")

# Confusion matrix plot (matplotlib only)
cm = confusion_matrix(y_test, y_pred, labels=[0,1])
fig, ax = plt.subplots(figsize=(5, 4))
im = ax.imshow(cm, cmap="Blues")
ax.set_title("Confusion Matrix")
ax.set_xlabel("Predicted")
ax.set_ylabel("Actual")
ax.set_xticks([0,1]); ax.set_xticklabels(["Legit","Phish"])
ax.set_yticks([0,1]); ax.set_yticklabels(["Legit","Phish"])

# Annotate counts
for i in range(cm.shape[0]):
    for j in range(cm.shape[1]):
        ax.text(j, i, cm[i, j], ha="center", va="center", color="black")

plt.tight_layout()
cm_path = os.path.join(REPORTS_DIR, "confusion_matrix.png")
plt.savefig(cm_path)
plt.close(fig)
print(f"[+] Confusion matrix saved to {cm_path}")

# Feature importance plot
importances = model.feature_importances_
order = np.argsort(importances)[::-1]
sorted_features = np.array(EXPECTED)[order]
sorted_importances = importances[order]

fig2, ax2 = plt.subplots(figsize=(8, 6))
ax2.barh(sorted_features[::-1], sorted_importances[::-1])  # reverse for top at bottom
ax2.set_title("Feature Importances (RandomForest)")
ax2.set_xlabel("Importance")
plt.tight_layout()
fi_path = os.path.join(REPORTS_DIR, "feature_importance.png")
plt.savefig(fi_path)
plt.close(fig2)
print(f"[+] Feature importance plot saved to {fi_path}")

# =========================
# Save model + artifacts
# =========================
joblib.dump(model, MODEL_PATH)
print(f"[+] Model saved to {MODEL_PATH}")

# Save the exact feature order used at training time
with open(SCHEMA_OUT, "w", encoding="utf-8") as f:
    f.write("\n".join(EXPECTED))
print(f"[+] Feature schema saved to {SCHEMA_OUT}")

# Save a small text summary with metrics
with open(METRICS_OUT, "w", encoding="utf-8") as f:
    f.write(f"Model path: {MODEL_PATH}\n")
    f.write(f"Dataset path: {DATASET_PATH}\n")
    f.write(f"Train size: {len(X_train)} | Test size: {len(X_test)}\n")
    f.write(f"Accuracy: {acc:.4f}\n\n")
    f.write("Classification report:\n")
    f.write(report_text)
print(f"[+] Metrics summary written to {METRICS_OUT}")

print("\n[✓] Training complete. You can now run:  streamlit run app.py")
