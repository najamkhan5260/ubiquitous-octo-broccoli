from pathlib import Path

import pandas as pd

from sklearn.ensemble import ExtraTreesClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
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

def main():
    df = pd.read_csv(DATA)

    train, test = train_test_split(
        df,
        test_size=0.20,
        random_state=42,
        stratify=df["label"]
    )

    model = ExtraTreesClassifier(
        n_estimators=200,
        random_state=42,
        class_weight="balanced",
        min_samples_leaf=1,
        n_jobs=-1
    )

    model.fit(train[FEATURES], train["label"])

    probabilities = model.predict_proba(test[FEATURES])
    classes = list(model.classes_)

    suspicious_index = classes.index("Suspicious")
    other_indices = [
        i for i, name in enumerate(classes)
        if name != "Suspicious"
    ]

    y_true = test["label"].to_numpy()

    print("EXTRA TREES — SUSPICIOUS THRESHOLD COMPARISON")
    print("Test records:", len(test))

    for threshold in [0.10, 0.15, 0.20, 0.25]:
        predictions = []

        for row in probabilities:
            if row[suspicious_index] >= threshold:
                predictions.append("Suspicious")
            else:
                best_other = max(other_indices, key=lambda i: row[i])
                predictions.append(classes[best_other])

        print("\nThreshold:", threshold)
        print("Accuracy:", round(accuracy_score(y_true, predictions), 4))
        print(
            "Suspicious precision:",
            round(precision_score(
                y_true, predictions,
                labels=["Suspicious"],
                average="macro",
                zero_division=0
            ), 4)
        )
        print(
            "Suspicious recall:",
            round(recall_score(
                y_true, predictions,
                labels=["Suspicious"],
                average="macro",
                zero_division=0
            ), 4)
        )
        print(
            "Suspicious F1:",
            round(f1_score(
                y_true, predictions,
                labels=["Suspicious"],
                average="macro",
                zero_division=0
            ), 4)
        )
        print(
            "Confusion matrix [Brute Force, Normal, Suspicious]:"
        )
        print(confusion_matrix(
            y_true,
            predictions,
            labels=["Brute Force", "Normal", "Suspicious"]
        ))

    scenario = pd.DataFrame(
        [[8, 2, 2, 5, 1.6]],
        columns=FEATURES
    )
    scenario_probabilities = model.predict_proba(scenario)[0]
    print("\nModerate scenario probabilities:")
    print(dict(zip(classes, scenario_probabilities.round(3))))


if __name__ == "__main__":
    main()
