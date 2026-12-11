from pathlib import Path

import joblib
import pandas as pd

from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "ml" / "data" / "login_activity_dataset_v2.csv"
MODEL_PATH = ROOT / "ml" / "models" / "cybershield_model_v2_candidate.pkl"

FEATURES = [
    "failed_attempts",
    "unique_accounts",
    "unique_source_ips",
    "time_window_minutes",
    "attempts_per_minute"
]
LABELS = ["Brute Force", "Normal", "Suspicious"]


def main():
    df = pd.read_csv(DATA)
    _, artifact = train_test_split(
        df,
        test_size=0.20,
        random_state=42,
        stratify=df["label"]
    )

    train, test = train_test_split(
        df,
        test_size=0.20,
        random_state=42,
        stratify=df["label"]
    )

    X_train, y_train = train[FEATURES], train["label"]
    X_test, y_test = test[FEATURES], test["label"]

    models = {
        "Random Forest leaf=1": RandomForestClassifier(
            n_estimators=200,
            random_state=42,
            class_weight="balanced",
            min_samples_leaf=1,
            n_jobs=-1
        ),
        "Extra Trees leaf=1": ExtraTreesClassifier(
            n_estimators=200,
            random_state=42,
            class_weight="balanced",
            min_samples_leaf=1,
            n_jobs=-1
        )
    }

    scenario = pd.DataFrame(
        [[8, 2, 2, 5, 1.6]],
        columns=FEATURES
    )

    print("SAME TRAIN/TEST SPLIT FOR ALL MODELS")
    print("Training:", len(train), "| Testing:", len(test))

    for name, model in models.items():
        print("\n" + "=" * 55)
        print(name)
        model.fit(X_train, y_train)

        predictions = model.predict(X_test)
        print("Accuracy:", round(accuracy_score(y_test, predictions), 4))
        print(classification_report(
            y_test, predictions, labels=LABELS, zero_division=0
        ))

        print("Moderate scenario prediction:", model.predict(scenario)[0])
        probabilities = model.predict_proba(scenario)[0]
        print("Scenario probabilities:", dict(zip(
            model.classes_, probabilities.round(3)
        )))

    current = joblib.load(MODEL_PATH)["model"]
    print("\nExisting V2 candidate remains unchanged.")
    print("Current candidate moderate prediction:", current.predict(scenario)[0])


if __name__ == "__main__":
    main()
