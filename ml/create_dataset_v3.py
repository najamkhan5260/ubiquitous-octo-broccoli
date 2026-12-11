from pathlib import Path
import pandas as pd
import numpy as np

ROOT = Path(__file__).resolve().parent.parent

SOURCE = ROOT / "ml" / "data" / "login_activity_dataset_v2.csv"
OUTPUT = ROOT / "ml" / "data" / "login_activity_dataset_v3.csv"

BASE_FEATURES = [
    "failed_attempts",
    "unique_accounts",
    "unique_source_ips",
    "time_window_minutes",
    "attempts_per_minute"
]

NEW_FEATURES = [
    "attempts_per_account",
    "attempts_per_ip",
    "accounts_per_ip"
]

LABELS = {"Brute Force", "Normal", "Suspicious"}

print("=" * 60)
print("CYBERSHIELD AI - V3 FEATURE ENGINEERING")
print("=" * 60)

if not SOURCE.exists():
    raise FileNotFoundError(f"V2 dataset not found: {SOURCE}")

df = pd.read_csv(SOURCE)

required = BASE_FEATURES + ["label"]

if not all(col in df.columns for col in required):
    raise ValueError("V2 dataset is missing required columns.")

if df[required].isnull().any().any():
    raise ValueError("Missing values found.")

if not set(df["label"].unique()).issubset(LABELS):
    raise ValueError("Unexpected labels found.")

if (df["unique_accounts"] <= 0).any():
    raise ValueError("Invalid unique_accounts values.")

if (df["unique_source_ips"] <= 0).any():
    raise ValueError("Invalid unique_source_ips values.")

if (df["time_window_minutes"] <= 0).any():
    raise ValueError("Invalid time_window_minutes values.")

if (df["failed_attempts"] <= 0).any():
    raise ValueError("Invalid failed_attempts values.")

# Verify existing rate feature
expected_rate = (
    df["failed_attempts"] / df["time_window_minutes"]
)

if not np.allclose(
    df["attempts_per_minute"],
    np.round(expected_rate, 2),
    rtol=1e-5,
    atol=1e-5
):
    raise ValueError("Existing attempts_per_minute values are inconsistent.")

# Engineer additional behavioral features
df["attempts_per_account"] = (
    df["failed_attempts"] / df["unique_accounts"]
)

df["attempts_per_ip"] = (
    df["failed_attempts"] / df["unique_source_ips"]
)

df["accounts_per_ip"] = (
    df["unique_accounts"] / df["unique_source_ips"]
)

# Validate engineered features
if not np.isfinite(df[NEW_FEATURES].to_numpy()).all():
    raise ValueError("Invalid engineered feature values.")

if df[BASE_FEATURES + NEW_FEATURES].duplicated().any():
    raise ValueError("Duplicate feature combinations detected.")

# Save new dataset; original V2 remains untouched
OUTPUT.parent.mkdir(parents=True, exist_ok=True)
df.to_csv(OUTPUT, index=False)

# Reload and verify saved dataset
verified = pd.read_csv(OUTPUT)

if len(verified) != len(df):
    raise RuntimeError("Saved dataset row count mismatch.")

if not np.allclose(
    verified[NEW_FEATURES].to_numpy(),
    df[NEW_FEATURES].to_numpy()
):
    raise RuntimeError("Saved feature verification failed.")

print("\nV3 dataset created and verified.")
print(f"Records: {len(verified)}")
print(f"Total features: {len(BASE_FEATURES + NEW_FEATURES)}")
print(f"New features: {', '.join(NEW_FEATURES)}")

print("\nClass distribution:")
print(verified["label"].value_counts().to_string())

print("\nDuplicate feature combinations:")
print(verified[BASE_FEATURES + NEW_FEATURES].duplicated().sum())

print(f"\nSaved at: {OUTPUT}")
print("\nOriginal V2 dataset: UNCHANGED")

