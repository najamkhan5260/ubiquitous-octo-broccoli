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


def main():
    project_folder = Path(__file__).resolve().parent.parent

    dataset_path = (
        project_folder / "ml" / "data" / "login_activity_dataset.csv"
    )

    model_folder = project_folder / "ml" / "models"
    model_folder.mkdir(parents=True, exist_ok=True)

    # Keep the existing production model untouched.
    candidate_path = model_folder / "cybershield_model_candidate.pkl"

    features = [
        "failed_attempts",
        "unique_accounts",
        "unique_source_ips",
        "time_window_minutes",
        "attempts_per_minute"
    ]

    print("Loading dataset...")
    df = pd.read_csv(dataset_path)

    required_columns = features + ["label"]

    if not set(required_columns).issubset(df.columns):
        raise ValueError("Dataset is missing required columns.")

    if df[required_columns].isnull().any().any():
        raise ValueError("Dataset contains missing values.")

    # Every feature combination must have exactly one label.
    label_counts = df.groupby(features)["label"].nunique()

    if (label_counts > 1).any():
        raise ValueError("Conflicting labels detected. Training stopped.")

    # Split unique feature combinations, not duplicate rows.
    unique_groups = (
        df[features + ["label"]]
        .drop_duplicates()
        .reset_index(drop=True)
    )

    class_counts = unique_groups["label"].value_counts()

    if (class_counts < 2).any():
        raise ValueError(
            "Each class needs at least two unique combinations."
        )

    print("\nUnique combinations per class:")
    print(class_counts.to_string())

    train_groups, test_groups = train_test_split(
        unique_groups,
        test_size=0.20,
        random_state=42,
        stratify=unique_groups["label"]
    )

    train_keys = set(
        train_groups[features].itertuples(index=False, name=None)
    )

    test_keys = set(
        test_groups[features].itertuples(index=False, name=None)
    )

    if train_keys.intersection(test_keys):
        raise ValueError("Train/test leakage detected.")

    row_keys = pd.Series(
        list(df[features].itertuples(index=False, name=None)),
        index=df.index
    )

    train_mask = row_keys.isin(train_keys)
    test_mask = row_keys.isin(test_keys)

    X_train = df.loc[train_mask, features]
    y_train = df.loc[train_mask, "label"]

    X_test = df.loc[test_mask, features]
    y_test = df.loc[test_mask, "label"]

    if set(y_train.unique()) != set(df["label"].unique()):
        raise ValueError("Training split is missing a class.")

    if set(y_test.unique()) != set(df["label"].unique()):
        raise ValueError("Testing split is missing a class.")

    print("\nGROUP-BASED SPLIT:")
    print("Training records:", len(X_train))
    print("Testing records:", len(X_test))
    print("Training unique groups:", len(train_keys))
    print("Testing unique groups:", len(test_keys))
    print("Train/test overlap:", len(train_keys.intersection(test_keys)))

    print("\nTraining Random Forest model...")

    model = RandomForestClassifier(
        n_estimators=100,
        random_state=42,
        class_weight="balanced"
    )

    model.fit(X_train, y_train)

    predictions = model.predict(X_test)

    accuracy = accuracy_score(y_test, predictions)

    labels = ["Brute Force", "Normal", "Suspicious"]

    print("\nMODEL TRAINING COMPLETED!")
    print(f"Accuracy: {accuracy:.4f}")

    print("\nClassification Report:")
    print(
        classification_report(
            y_test,
            predictions,
            labels=labels,
            zero_division=0
        )
    )

    print("Confusion Matrix:")
    print(confusion_matrix(y_test, predictions, labels=labels))

    print("\nTEST CLASS DISTRIBUTION:")
    print(y_test.value_counts().to_string())

    # Save a candidate model, never overwrite the active model here.
    joblib.dump(
        {
            "model": model,
            "features": features
        },
        candidate_path
    )

    # Verify the saved candidate can be loaded.
    saved_data = joblib.load(candidate_path)

    if (
        not isinstance(saved_data, dict)
        or saved_data.get("features") != features
        or "model" not in saved_data
    ):
        raise ValueError("Saved candidate model verification failed.")

    print("\nCANDIDATE MODEL SAVED AND VERIFIED!")
    print(candidate_path)

    print("\nIMPORTANT:")
    print("This is a synthetic-data evaluation.")
    print("Normal class has very few unique combinations.")
    print("Results are not proof of real-world accuracy.")
    print("The existing production model was not modified.")


if __name__ == "__main__":
    main()
