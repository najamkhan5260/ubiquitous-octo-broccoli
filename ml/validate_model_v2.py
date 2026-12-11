from pathlib import Path

import joblib
import pandas as pd

from sklearn.ensemble import ExtraTreesClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "ml" / "data" / "login_activity_dataset_v2.csv"

FEATURES = [
    "failed_attempts",
    "unique_accounts",
    "unique_source_ips",
    "time_window_minutes",
    "attempts_per_minute"
]

LABELS = ["Brute Force", "Normal", "Suspicious"]
THRESHOLDS = [0.10, 0.15, 0.20, 0.25, 0.30]


def apply_threshold(probabilities, classes, threshold):
    suspicious_index = list(classes).index("Suspicious")
    other_indices = [
        i for i, name in enumerate(classes)
        if name != "Suspicious"
    ]

    predictions = []

    for row in probabilities:
        if row[suspicious_index] >= threshold:
            predictions.append("Suspicious")
        else:
            best = max(other_indices, key=lambda i: row[i])
            predictions.append(classes[best])

    return predictions


def metrics(y_true, predictions):
    return {
        "accuracy": accuracy_score(y_true, predictions),
        "precision": precision_score(
            y_true, predictions,
            labels=["Suspicious"],
            average="macro",
            zero_division=0
        ),
        "recall": recall_score(
            y_true, predictions,
            labels=["Suspicious"],
            average="macro",
            zero_division=0
        ),
        "f1": f1_score(
            y_true, predictions,
            labels=["Suspicious"],
            average="macro",
            zero_division=0
        )
    }


def main():
    df = pd.read_csv(DATA)

    if df[FEATURES + ["label"]].isnull().any().any():
        raise ValueError("Dataset contains missing values.")

    if not df["label"].isin(LABELS).all():
        raise ValueError("Unexpected dataset labels.")

    train_val, test = train_test_split(
        df,
        test_size=0.20,
        random_state=42,
        stratify=df["label"]
    )

    train, validation = train_test_split(
        train_val,
        test_size=0.25,
        random_state=42,
        stratify=train_val["label"]
    )

    print("DATA SPLIT")
    print("Training:", len(train))
    print("Validation:", len(validation))
    print("Final test:", len(test))

    model = ExtraTreesClassifier(
        n_estimators=200,
        random_state=42,
        class_weight="balanced",
        min_samples_leaf=1,
        n_jobs=-1
    )

    model.fit(train[FEATURES], train["label"])

    validation_probabilities = model.predict_proba(
        validation[FEATURES]
    )

    results = []

    print("\nVALIDATION THRESHOLD COMPARISON")

    for threshold in THRESHOLDS:
        predictions = apply_threshold(
            validation_probabilities,
            model.classes_,
            threshold
        )

        result = metrics(validation["label"], predictions)
        results.append((threshold, result))

        print(
            f"Threshold {threshold:.2f} | "
            f"Accuracy {result['accuracy']:.4f} | "
            f"Precision {result['precision']:.4f} | "
            f"Recall {result['recall']:.4f} | "
            f"F1 {result['f1']:.4f}"
        )

    best_threshold, best_result = max(
        results,
        key=lambda item: (item[1]["f1"], item[1]["precision"])
    )

    print("\nSELECTED THRESHOLD:", best_threshold)
    print("Selection based on validation Suspicious F1.")

    # Final test is used only after threshold selection.
    test_probabilities = model.predict_proba(test[FEATURES])
    test_predictions = apply_threshold(
        test_probabilities,
        model.classes_,
        best_threshold
    )

    final_result = metrics(test["label"], test_predictions)

    print("\nFINAL HOLDOUT TEST RESULTS")
    for key, value in final_result.items():
        print(f"{key.capitalize()}: {value:.4f}")

    print("\nFinal classification report:")
    print(classification_report(
        test["label"],
        test_predictions,
        labels=LABELS,
        zero_division=0
    ))

    print("Final confusion matrix:")
    print(confusion_matrix(
        test["label"],
        test_predictions,
        labels=LABELS
    ))

    print("\nMODERATE SCENARIO")
    scenario = pd.DataFrame(
        [[8, 2, 2, 5, 1.6]],
        columns=FEATURES
    )

    scenario_probabilities = model.predict_proba(scenario)
    scenario_prediction = apply_threshold(
        scenario_probabilities,
        model.classes_,
        best_threshold
    )

    print("Prediction:", scenario_prediction[0])
    print(
        "Probabilities:",
        dict(zip(
            model.classes_,
            scenario_probabilities[0].round(3)
        ))
    )

    print("\nVALIDATION COMPLETE")
    print("No existing model or dataset was modified.")
    print("Reminder: evaluation data is synthetic.")


if __name__ == "__main__":
    main()
