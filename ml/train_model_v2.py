from pathlib import Path

import joblib
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

FEATURES = [
    "failed_attempts",
    "unique_accounts",
    "unique_source_ips",
    "time_window_minutes",
    "attempts_per_minute"
]

LABELS = ["Brute Force", "Normal", "Suspicious"]


def main():
    project = Path(__file__).resolve().parent.parent

    dataset_path = project / "ml" / "data" / "login_activity_dataset_v2.csv"
    candidate_path = project / "ml" / "models" / "cybershield_model_v2_candidate.pkl"

    if not dataset_path.is_file():
        raise FileNotFoundError(f"Dataset not found: {dataset_path}")

    df = pd.read_csv(dataset_path)

    required = FEATURES + ["label"]

    if not set(required).issubset(df.columns):
        raise ValueError("Dataset is missing required columns.")

    df = df[required].copy()

    if df.isnull().any().any():
        raise ValueError("Dataset contains missing values.")

    if not df["label"].isin(LABELS).all():
        raise ValueError("Dataset contains unknown labels.")

    for feature in FEATURES:
        if not pd.api.types.is_numeric_dtype(df[feature]):
            raise ValueError(f"Feature is not numeric: {feature}")

        if not (df[feature] > 0).all():
            raise ValueError(f"Invalid non-positive values: {feature}")

    expected_rate = (df["failed_attempts"] / df["time_window_minutes"]).round(2)

    if not (expected_rate == df["attempts_per_minute"]).all():
        raise ValueError("Attempts-per-minute validation failed.")

    if df.duplicated(subset=FEATURES).any():
        raise ValueError("Duplicate feature combinations detected.")

    print("DATASET VALIDATION PASSED")
    print("Records:", len(df))
    print("\nClass distribution:")
    print(df["label"].value_counts().to_string())

    train_data, test_data = train_test_split(
        df,
        test_size=0.20,
        random_state=42,
        stratify=df["label"]
    )

    X_train = train_data[FEATURES]
    y_train = train_data["label"]

    X_test = test_data[FEATURES]
    y_test = test_data["label"]

    model = RandomForestClassifier(
        n_estimators=200,
        random_state=42,
        class_weight="balanced",
        min_samples_leaf=2,
        n_jobs=-1
    )

    print("\nTraining V2 candidate model...")
    model.fit(X_train, y_train)

    predictions = model.predict(X_test)

    print("\nV2 MODEL EVALUATION")
    print("Accuracy:", round(accuracy_score(y_test, predictions), 4))

    print("\nClassification report:")
    print(classification_report(
        y_test,
        predictions,
        labels=LABELS,
        zero_division=0
    ))

    print("Confusion matrix:")
    print(confusion_matrix(y_test, predictions, labels=LABELS))

    candidate_path.parent.mkdir(parents=True, exist_ok=True)

    joblib.dump(
        {
            "model": model,
            "features": FEATURES,
            "dataset_version": "v2",
            "training_records": len(train_data),
            "evaluation_records": len(test_data),
            "synthetic_data": True
        },
        candidate_path
    )

    saved = joblib.load(candidate_path)

    if saved.get("features") != FEATURES:
        raise RuntimeError("Candidate feature verification failed.")

    if saved["model"].n_features_in_ != len(FEATURES):
        raise RuntimeError("Candidate model feature count mismatch.")

    print("\nV2 CANDIDATE SAVED AND VERIFIED")
    print(candidate_path)
    print("\nProduction model was NOT modified.")


if __name__ == "__main__":
    main()
