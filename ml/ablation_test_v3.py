from pathlib import Path
import numpy as np
import pandas as pd

from sklearn.ensemble import ExtraTreesClassifier
from sklearn.model_selection import train_test_split, StratifiedKFold
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    precision_score,
    recall_score
)

ROOT = Path(__file__).resolve().parent.parent
DATA_PATH = ROOT / "ml" / "data" / "login_activity_dataset_v3.csv"

ALL_FEATURES = [
    "failed_attempts",
    "unique_accounts",
    "unique_source_ips",
    "time_window_minutes",
    "attempts_per_minute",
    "attempts_per_account",
    "attempts_per_ip",
    "accounts_per_ip"
]

REDUCED_FEATURES = [
    "failed_attempts",
    "unique_accounts",
    "time_window_minutes",
    "attempts_per_minute",
    "attempts_per_account",
    "attempts_per_ip"
]

LABELS = ["Brute Force", "Normal", "Suspicious"]


def build_model():
    return ExtraTreesClassifier(
        n_estimators=200,
        class_weight="balanced",
        min_samples_leaf=1,
        random_state=42,
        n_jobs=-1
    )


print("=" * 65)
print("CYBERSHIELD AI - V3 FEATURE ABLATION EXPERIMENT")
print("=" * 65)

if not DATA_PATH.exists():
    raise FileNotFoundError(DATA_PATH)

df = pd.read_csv(DATA_PATH)

required = ALL_FEATURES + ["label"]

if not all(col in df.columns for col in required):
    raise ValueError("Required V3 features are missing.")

if df[required].isnull().any().any():
    raise ValueError("Missing values detected.")

if not np.isfinite(df[ALL_FEATURES].to_numpy()).all():
    raise ValueError("Invalid numeric values detected.")

if set(df["label"].unique()) != set(LABELS):
    raise ValueError("Unexpected class labels.")

if df[ALL_FEATURES].duplicated().any():
    raise ValueError("Duplicate feature combinations detected.")

X = df[ALL_FEATURES]
y = df["label"]

# Recreate the original 60/20/20 split.
# The final 20% remains reserved and untouched.
X_train_val, X_final_test, y_train_val, y_final_test = train_test_split(
    X, y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

X_train, X_validation, y_train, y_validation = train_test_split(
    X_train_val, y_train_val,
    test_size=0.25,
    random_state=42,
    stratify=y_train_val
)

print(f"\nTraining portion for cross-validation: {len(X_train)}")
print(f"Validation records excluded: {len(X_validation)}")
print(f"Final test records reserved: {len(X_final_test)}")

cv = StratifiedKFold(
    n_splits=5,
    shuffle=True,
    random_state=42
)

experiments = {
    "MODEL A - ALL 8 FEATURES": ALL_FEATURES,
    "MODEL B - REDUCED 6 FEATURES": REDUCED_FEATURES
}

results = {}

for experiment_name, features in experiments.items():

    print("\n" + "=" * 65)
    print(experiment_name)
    print("=" * 65)

    fold_results = []

    for fold_number, (train_idx, test_idx) in enumerate(
        cv.split(X_train[features], y_train),
        start=1
    ):
        X_fold_train = X_train.iloc[train_idx][features]
        X_fold_test = X_train.iloc[test_idx][features]

        y_fold_train = y_train.iloc[train_idx]
        y_fold_test = y_train.iloc[test_idx]

        model = build_model()
        model.fit(X_fold_train, y_fold_train)

        predictions = model.predict(X_fold_test)

        metrics = {
            "accuracy": accuracy_score(y_fold_test, predictions),
            "macro_f1": f1_score(
                y_fold_test, predictions,
                average="macro",
                zero_division=0
            ),
            "suspicious_precision": precision_score(
                y_fold_test, predictions,
                labels=["Suspicious"],
                average="macro",
                zero_division=0
            ),
            "suspicious_recall": recall_score(
                y_fold_test, predictions,
                labels=["Suspicious"],
                average="macro",
                zero_division=0
            ),
            "suspicious_f1": f1_score(
                y_fold_test, predictions,
                labels=["Suspicious"],
                average="macro",
                zero_division=0
            )
        }

        fold_results.append(metrics)

        print(
            f"Fold {fold_number}: "
            f"Accuracy={metrics['accuracy']:.4f} | "
            f"Macro-F1={metrics['macro_f1']:.4f} | "
            f"Suspicious-F1={metrics['suspicious_f1']:.4f}"
        )

    result_df = pd.DataFrame(fold_results)
    results[experiment_name] = result_df

    print("\nCross-validation summary:")
    for metric in result_df.columns:
        print(
            f"{metric}: "
            f"{result_df[metric].mean():.4f} "
            f"+/- {result_df[metric].std():.4f}"
        )

print("\n" + "=" * 65)
print("FINAL ABLATION COMPARISON")
print("=" * 65)

for metric in [
    "accuracy",
    "macro_f1",
    "suspicious_precision",
    "suspicious_recall",
    "suspicious_f1"
]:
    score_a = results["MODEL A - ALL 8 FEATURES"][metric].mean()
    score_b = results["MODEL B - REDUCED 6 FEATURES"][metric].mean()

    print(
        f"{metric}: "
        f"8 features={score_a:.4f} | "
        f"6 features={score_b:.4f} | "
        f"Difference={score_b - score_a:+.4f}"
    )

print("\n" + "=" * 65)
print("INTEGRITY CHECK")
print("=" * 65)
print("Cross-validation records: training portion only")
print("Validation records used: NO")
print("Final test records used: NO")
print("Production model modified: NO")
print("V3 candidate modified: NO")
print("Dataset modified: NO")
print("Model artifacts saved: NO")
print("Experiment completed.")
