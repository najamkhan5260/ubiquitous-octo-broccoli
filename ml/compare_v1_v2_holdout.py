from pathlib import Path
import joblib
import pandas as pd
import numpy as np

from sklearn.model_selection import train_test_split
from sklearn.ensemble import ExtraTreesClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

ROOT = Path(__file__).resolve().parent.parent
DATA_PATH = ROOT / "ml" / "data" / "login_activity_dataset_v2.csv"
V1_PATH = ROOT / "ml" / "models" / "cybershield_model.pkl"

FEATURES = [
    "failed_attempts",
    "unique_accounts",
    "unique_source_ips",
    "time_window_minutes",
    "attempts_per_minute"
]

LABELS = ["Brute Force", "Normal", "Suspicious"]
SUSPICIOUS_THRESHOLD = 0.30

# 1. Load and validate dataset
df = pd.read_csv(DATA_PATH)

required = FEATURES + ["label"]
if not all(col in df.columns for col in required):
    raise ValueError("Dataset is missing required columns.")

if df[required].isnull().any().any():
    raise ValueError("Dataset contains missing values.")

if set(df["label"].unique()) != set(LABELS):
    raise ValueError("Unexpected labels found in dataset.")

X = df[FEATURES]
y = df["label"]

# 2. Recreate the same 60/20/20 split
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

# 3. Train temporary V2 model on training data only
v2_model = ExtraTreesClassifier(
    n_estimators=200,
    class_weight="balanced",
    min_samples_leaf=1,
    random_state=42,
    n_jobs=-1
)

v2_model.fit(X_train, y_train)

# 4. Load existing production V1 model (read-only)
if not V1_PATH.exists():
    raise FileNotFoundError(f"Production model not found: {V1_PATH}")

artifact = joblib.load(V1_PATH)

if isinstance(artifact, dict):
    v1_model = artifact.get("model")
    v1_features = artifact.get("features", FEATURES)
else:
    v1_model = artifact
    v1_features = FEATURES

if v1_model is None:
    raise ValueError("Could not load model from production artifact.")

if list(v1_features) != FEATURES:
    raise ValueError(
        f"V1 feature order mismatch. Found: {v1_features}"
    )

if set(v1_model.classes_) != set(LABELS):
    raise ValueError(
        f"V1 model classes mismatch: {v1_model.classes_}"
    )

# 5. Generate predictions on exactly the same test records
v1_predictions = v1_model.predict(X_test[FEATURES])

v2_probabilities = v2_model.predict_proba(X_test[FEATURES])
v2_classes = list(v2_model.classes_)

def apply_suspicious_threshold(probabilities):
    predictions = []

    for row in probabilities:
        probability_map = dict(zip(v2_classes, row))

        if probability_map["Suspicious"] >= SUSPICIOUS_THRESHOLD:
            predictions.append("Suspicious")
        else:
            other_classes = ["Brute Force", "Normal"]
            best_class = max(
                other_classes,
                key=lambda name: probability_map[name]
            )
            predictions.append(best_class)

    return np.array(predictions)

v2_predictions = apply_suspicious_threshold(v2_probabilities)

# 6. Display evaluation
def evaluate(name, predictions):
    print("\n" + "=" * 65)
    print(name)
    print("=" * 65)

    print(f"Accuracy: {accuracy_score(y_test, predictions):.4f}")

    print("\nClassification Report:")
    print(classification_report(
        y_test,
        predictions,
        labels=LABELS,
        zero_division=0
    ))

    print("Confusion Matrix (Brute Force, Normal, Suspicious):")
    print(confusion_matrix(
        y_test,
        predictions,
        labels=LABELS
    ))

    normal_false_alerts = sum(
        (y_test == "Normal") & (predictions != "Normal")
    )
    print(f"\nNormal records incorrectly flagged: {normal_false_alerts}")

evaluate("V1 - EXISTING PRODUCTION MODEL", v1_predictions)
evaluate("V2 - EXTRATREES MODEL (Threshold 0.30)", v2_predictions)

print("\n" + "=" * 65)
print("COMPARISON COMPLETED")
print("=" * 65)
print(f"Training records: {len(X_train)}")
print(f"Validation records reserved: {len(X_val)}")
print(f"Final test records: {len(X_test)}")
print("Production model changed: NO")
print("Production model replaced: NO")
print("Dataset changed: NO")
