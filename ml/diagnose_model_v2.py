from pathlib import Path

import joblib
import pandas as pd
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parent.parent

DATASET = ROOT / "ml" / "data" / "login_activity_dataset_v2.csv"
MODEL = ROOT / "ml" / "models" / "cybershield_model_v2_candidate.pkl"

FEATURES = [
    "failed_attempts",
    "unique_accounts",
    "unique_source_ips",
    "time_window_minutes",
    "attempts_per_minute"
]


def rule_score(row):
    attempts = row["failed_attempts"]
    accounts = row["unique_accounts"]
    ips = row["unique_source_ips"]
    rate = attempts / row["time_window_minutes"]

    return (
        min(rate / 8, 1) * 35
        + min(attempts / 40, 1) * 20
        + min((attempts / accounts) / 8, 1) * 25
        + min((attempts / ips) / 10, 1) * 20
    )


def rule_label(score):
    if score >= 65:
        return "Brute Force"
    if score >= 30:
        return "Suspicious"
    return "Normal"


def main():
    df = pd.read_csv(DATASET)
    artifact = joblib.load(MODEL)
    model = artifact["model"]

    _, test_data = train_test_split(
        df,
        test_size=0.20,
        random_state=42,
        stratify=df["label"]
    )

    test_data = test_data.copy()
    test_data["predicted"] = model.predict(test_data[FEATURES])
    test_data["rule_score"] = test_data.apply(rule_score, axis=1)
    test_data["rule_expected"] = test_data["rule_score"].apply(rule_label)

    missed = test_data[
        (test_data["label"] == "Suspicious")
        & (test_data["predicted"] != "Suspicious")
    ].copy()

    print("SUSPICIOUS FALSE NEGATIVES:", len(missed))
    print("\nMissed records (first 20):")

    columns = FEATURES + [
        "rule_score", "rule_expected", "predicted"
    ]

    if len(missed):
        print(missed[columns].head(20).to_string(index=False))
    else:
        print("No missed Suspicious records.")

    print("\nLABEL CONSISTENCY CHECK:")
    print(
        "Dataset labels differing from rule:",
        int((test_data["label"] != test_data["rule_expected"]).sum())
    )

    scenario = pd.DataFrame(
        [[8, 2, 2, 5, 1.6]],
        columns=FEATURES
    )

    score = rule_score(scenario.iloc[0])
    print("\nMODERATE SCENARIO:")
    print("Rule score:", round(score, 2))
    print("Rule expected:", rule_label(score))
    print("Model prediction:", model.predict(scenario)[0])
    print(
        "Model probabilities:",
        dict(zip(model.classes_, model.predict_proba(scenario)[0].round(3)))
    )


if __name__ == "__main__":
    main()
