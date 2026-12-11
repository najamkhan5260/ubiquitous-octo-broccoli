from pathlib import Path
import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import ExtraTreesClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support
)

ROOT = Path(__file__).resolve().parent.parent

DATA_PATH = ROOT / "ml" / "data" / "login_activity_dataset_v3.csv"
MODEL_PATH = ROOT / "ml" / "models" / "cybershield_model_v3_candidate.pkl"

V2_FEATURES = [
    "failed_attempts",
    "unique_accounts",
    "unique_source_ips",
    "time_window_minutes",
    "attempts_per_minute"
]

V3_FEATURES = V2_FEATURES + [
    "attempts_per_account",
    "attempts_per_ip",
    "accounts_per_ip"
]

LABELS = ["Brute Force", "Normal", "Suspicious"]
THRESHOLDS = [0.10, 0.15, 0.20, 0.25, 0.30, 0.35, 0.40, 0.45, 0.50]


def build_model():
    return ExtraTreesClassifier(
        n_estimators=200,
        class_weight="balanced",
        min_samples_leaf=1,
        random_state=42,
        n_jobs=-1
    )


def predict_with_threshold(model, X, threshold):
    probabilities = model.predict_proba(X)
    classes = list(model.classes_)
    predictions = []

    for row in probabilities:
        scores = dict(zip(classes, row))

        if scores["Suspicious"] >= threshold:
            predictions.append("Suspicious")
        else:
            other_classes = ["Brute Force", "Normal"]
            best = max(other_classes, key=lambda c: scores[c])
            predictions.append(best)

    return np.array(predictions)


def select_threshold(model, X_val, y_val):
    best_threshold = None
    best_f1 = -1
    best_precision = -1

    for threshold in THRESHOLDS:
        predictions = predict_with_threshold(
            model, X_val, threshold
        )

        precision, recall, f1, _ = precision_recall_fscore_support(
            y_val,
            predictions,
            labels=["Suspicious"],
            average=None,
            zero_division=0
        )

        p = float(precision[0])
        score = float(f1[0])

        if (
            score > best_f1
            or (score == best_f1 and p > best_precision)
        ):
            best_threshold = threshold
            best_f1 = score
            best_precision = p

    return best_threshold, best_f1, best_precision


def evaluate(name, model, X_test, y_test, threshold):
    predictions = predict_with_threshold(
        model, X_test, threshold
    )

    print("\n" + "=" * 65)
    print(name)
    print("=" * 65)

    print(f"Selected threshold: {threshold:.2f}")
    print(f"Accuracy: {accuracy_score(y_test, predictions):.4f}")

    print("\nClassification Report:")
    print(classification_report(
        y_test,
        predictions,
        labels=LABELS,
        zero_division=0
    ))

    print("Confusion Matrix:")
    print(confusion_matrix(
        y_test,
        predictions,
        labels=LABELS
    ))

    normal_false_alerts = int(
        ((y_test == "Normal") & (predictions != "Normal")).sum()
    )

    missed_suspicious = int(
        ((y_test == "Suspicious") & (predictions != "Suspicious")).sum()
    )

    print(f"\nNormal records incorrectly flagged: {normal_false_alerts}")
    print(f"Suspicious records missed: {missed_suspicious}")

    return predictions


print("=" * 65)
print("CYBERSHIELD AI - V2 vs V3 FAIR MODEL EVALUATION")
print("=" * 65)

if not DATA_PATH.exists():
    raise FileNotFoundError(DATA_PATH)

df = pd.read_csv(DATA_PATH)

required = V3_FEATURES + ["label"]

if not all(column in df.columns for column in required):
    raise ValueError("Required V3 columns are missing.")

if df[required].isnull().any().any():
    raise ValueError("Missing values found.")

if not np.isfinite(df[V3_FEATURES].to_numpy()).all():
    raise ValueError("Invalid numeric feature values.")

if set(df["label"].unique()) != set(LABELS):
    raise ValueError("Unexpected labels found.")

if df[V3_FEATURES].duplicated().any():
    raise ValueError("Duplicate V3 feature combinations found.")

X = df[V3_FEATURES]
y = df["label"]

# Same 60/20/20 split for both models
X_train_val, X_test, y_train_val, y_test = train_test_split(
    X, y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

X_train, X_val, y_train, y_val = train_test_split(
    X_train_val, y_train_val,
    test_size=0.25,
    random_state=42,
    stratify=y_train_val
)

print(f"\nTraining records: {len(X_train)}")
print(f"Validation records: {len(X_val)}")
print(f"Final test records: {len(X_test)}")

# Train V2 baseline on the same training records
print("\nTraining V2 baseline...")
v2_model = build_model()
v2_model.fit(X_train[V2_FEATURES], y_train)

v2_threshold, v2_val_f1, v2_val_precision = select_threshold(
    v2_model,
    X_val[V2_FEATURES],
    y_val
)

# Train V3 using all eight features
print("Training V3 model...")
v3_model = build_model()
v3_model.fit(X_train[V3_FEATURES], y_train)

v3_threshold, v3_val_f1, v3_val_precision = select_threshold(
    v3_model,
    X_val[V3_FEATURES],
    y_val
)

print("\nValidation threshold selection:")
print(
    f"V2 threshold: {v2_threshold:.2f} | "
    f"Suspicious F1: {v2_val_f1:.4f} | "
    f"Precision: {v2_val_precision:.4f}"
)
print(
    f"V3 threshold: {v3_threshold:.2f} | "
    f"Suspicious F1: {v3_val_f1:.4f} | "
    f"Precision: {v3_val_precision:.4f}"
)

# Save V3 candidate only; final test data is not used for training
artifact = {
    "model": v3_model,
    "features": V3_FEATURES,
    "dataset_version": "v3",
    "threshold": v3_threshold,
    "training_records": len(X_train),
    "validation_records": len(X_val),
    "synthetic_data": True,
    "model_type": "ExtraTreesClassifier"
}

MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
joblib.dump(artifact, MODEL_PATH)

# Reload and verify candidate
loaded = joblib.load(MODEL_PATH)

if loaded["features"] != V3_FEATURES:
    raise RuntimeError("Candidate feature verification failed.")

if loaded["model"].n_features_in_ != len(V3_FEATURES):
    raise RuntimeError("Candidate model input size mismatch.")

if loaded["threshold"] != v3_threshold:
    raise RuntimeError("Candidate threshold verification failed.")

print(f"\nV3 candidate saved and verified: {MODEL_PATH}")

# One-time evaluation on the same untouched final test records
v2_predictions = evaluate(
    "V2 BASELINE - 5 FEATURES",
    v2_model,
    X_test[V2_FEATURES],
    y_test,
    v2_threshold
)

v3_predictions = evaluate(
    "V3 MODEL - 8 FEATURES",
    loaded["model"],
    X_test[V3_FEATURES],
    y_test,
    loaded["threshold"]
)

print("\n" + "=" * 65)
print("FINAL COMPARISON")
print("=" * 65)

print(f"V2 accuracy: {accuracy_score(y_test, v2_predictions):.4f}")
print(f"V3 accuracy: {accuracy_score(y_test, v3_predictions):.4f}")

print("\nProduction model changed: NO")
print("V2 candidate changed: NO")
print("V3 candidate saved: YES")
print("Final test used for training: NO")
print("Data type: SYNTHETIC")
print("\nEvaluation completed.")
