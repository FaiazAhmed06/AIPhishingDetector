# aiphish_prepare.py
# -----------------------------
# AIPhishingdetector — Prepare/normalize a raw CSV into the exact
# feature schema used by the app and training script.
#
# Input : model/email_dataset.csv
# Output: model/email_dataset_prepared.csv
#
# What this does:
# - Detects/creates a numeric label column (0=legit, 1=phishing)
# - Renames common alternate column names to the expected schema
# - Adds any missing expected columns (filled with 0)
# - Keeps ONLY expected features + label, in the correct order
# - Ensures all features are numeric
# -----------------------------

import os
import pandas as pd
import numpy as np

SRC = "model/email_dataset.csv"                # your raw/working CSV
DST = "model/email_dataset_prepared.csv"       # normalized output

# Exact feature list expected by the app/model
EXPECTED = [
    "has_ip","has_at","url_length","domain_length","count_dots","count_hyphens",
    "count_subdomains","https_token","prefix_suffix","dns_record","web_traffic",
    "domain_age","iframe","mouse_over","right_click","popup_window",
    "submit_to_email","sfh","abnormal_url"
]

# Common alternate raw column names -> our expected names
ALT_NAMES = {
    # has_ip
    "having_ip_address": "has_ip",
    "has_ip_url": "has_ip",
    "ip_in_url": "has_ip",
    "url_has_ip": "has_ip",

    # has_at
    "having_at_symbol": "has_at",
    "has_at_in_url": "has_at",

    # url_length
    "url_length": "url_length",
    "url_len": "url_length",
    "length_url": "url_length",

    # domain_length
    "domain_length": "domain_length",
    "length_domain": "domain_length",

    # count_dots
    "count_dots": "count_dots",
    "num_dots": "count_dots",

    # count_hyphens
    "count_hyphens": "count_hyphens",
    "num_hyphens": "count_hyphens",

    # count_subdomains
    "count_subdomains": "count_subdomains",
    "subdomain_count": "count_subdomains",

    # https_token
    "https_token": "https_token",
    "contains_https_token": "https_token",

    # prefix_suffix
    "prefix_suffix": "prefix_suffix",
    "prefix-suffix": "prefix_suffix",

    # dns_record
    "dns_record": "dns_record",
    "dns_records": "dns_record",

    # web_traffic
    "web_traffic": "web_traffic",
    "alexa_traffic": "web_traffic",
    "web_traffic_rank": "web_traffic",

    # domain_age
    "domain_age": "domain_age",
    "domain_age_days": "domain_age",
    "domain_registration_length": "domain_age",

    # iframe
    "iframe": "iframe",
    "using_iframe": "iframe",

    # mouse_over
    "mouse_over": "mouse_over",
    "onmouseover": "mouse_over",

    # right_click
    "right_click": "right_click",
    "rightclickdisabled": "right_click",
    "right_click_disabled": "right_click",

    # popup_window
    "popup_window": "popup_window",
    "pop_up_window": "popup_window",

    # submit_to_email
    "submit_to_email": "submit_to_email",
    "submit_to_mail": "submit_to_email",

    # sfh
    "sfh": "sfh",

    # abnormal_url
    "abnormal_url": "abnormal_url",
}

# -----------------------------
# Helpers
# -----------------------------
def normalize_colname(name: str) -> str:
    """Lowercase, strip, replace spaces/dashes/extra chars for matching."""
    n = name.strip().lower()
    n = n.replace(" ", "_").replace("-", "_").replace("/", "_")
    n = n.replace("(", "").replace(")", "")
    return n

def map_label_series(s: pd.Series) -> pd.Series:
    """
    Convert a label-like series to 0/1.
    Known patterns:
      - {-1,1} -> map -1->1 (phish), 1->0 (legit)  [UCI style]
      - {'phishing','legit'} / {'phish','legit'} -> map to 1/0
      - already {0,1} -> keep
    Fallback: non-zero -> 1, else 0
    """
    # Work on lowercase strings; coerce numeric where possible
    s_raw = s.copy()

    # If numeric with only 0/1 present, return as is
    sn = pd.to_numeric(s_raw, errors="coerce")
    if sn.notna().all() and set(np.unique(sn.dropna())).issubset({0, 1}):
        return sn.astype(int)

    # If numeric with {-1,1} pattern (UCI), map
    if sn.notna().all() and set(np.unique(sn.dropna())).issubset({-1, 1}):
        return sn.map({-1: 1, 1: 0}).astype(int)

    # Try string mappings
    sl = s_raw.astype(str).str.strip().str.lower()
    mapping = {
        "phish": 1, "phishing": 1, "malicious": 1, "bad": 1, "spam": 1,
        "legit": 0, "legitimate": 0, "benign": 0, "good": 0
    }
    mapped = sl.map(mapping)
    if mapped.notna().any():
        mapped = mapped.fillna(0).astype(int)
        return mapped

    # Fallback: anything non-zero -> 1
    sn = pd.to_numeric(s_raw, errors="coerce").fillna(0)
    return (sn != 0).astype(int)

# -----------------------------
# Load
# -----------------------------
if not os.path.exists(SRC):
    raise FileNotFoundError(f"Could not find input CSV: {SRC}")

df = pd.read_csv(SRC)
orig_cols = list(df.columns)

# -----------------------------
# Build a normalized column map
# -----------------------------
norm_to_original = {}
for c in df.columns:
    norm = normalize_colname(c)
    norm_to_original[norm] = c

# Rename columns using ALT_NAMES and normalized keys
renames = {}
for norm, original in norm_to_original.items():
    # If normalized key directly matches expected
    if norm in EXPECTED:
        renames[original] = norm
        continue
    # If normalized key is in ALT_NAMES mapping
    if norm in ALT_NAMES:
        renames[original] = ALT_NAMES[norm]

df = df.rename(columns=renames)

# -----------------------------
# Ensure label exists and is numeric 0/1
# -----------------------------
label_col = None
for candidate in ["label", "Label", "result", "Result", "class", "target"]:
    if candidate in df.columns:
        label_col = candidate
        break

if label_col is None:
    # If no label column exists, default everything to 0 (legit)
    df["label"] = 0
else:
    df["label"] = map_label_series(df[label_col])
    if label_col != "label":
        df.drop(columns=[label_col], inplace=True)

# -----------------------------
# Ensure every expected feature exists; add missing with 0
# -----------------------------
for col in EXPECTED:
    if col not in df.columns:
        df[col] = 0

# Keep ONLY expected + label, in order
cols = EXPECTED + ["label"]
df = df[cols]

# Make sure features are numeric
for c in EXPECTED:
    df[c] = pd.to_numeric(df[c], errors="coerce").fillna(0)

# -----------------------------
# Save
# -----------------------------
os.makedirs(os.path.dirname(DST), exist_ok=True)
df.to_csv(DST, index=False)

# Small summary printout
missing_count = sum(1 for c in EXPECTED if c not in orig_cols)
extra_cols = [c for c in orig_cols if normalize_colname(c) not in set(EXPECTED) | set(ALT_NAMES.keys())]

print(f"[✓] Wrote {DST}")
print(f"[i] Rows: {len(df):,} | Features kept: {len(EXPECTED)} | Label present: yes")
if extra_cols:
    print(f"[i] Ignored extra columns: {extra_cols[:10]}{'...' if len(extra_cols) > 10 else ''}")
