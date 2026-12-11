import random
from pathlib import Path

import pandas as pd

SEED = 42
RECORDS_PER_CLASS = 1000
MAX_CANDIDATES = 250000

FEATURES = [
    "failed_attempts",
    "unique_accounts",
    "unique_source_ips",
    "time_window_minutes",
    "attempts_per_minute",
]

LABELS = ["Normal", "Suspicious", "Brute Force"]


def classify_behavior(attempts, accounts, ips, window):
    rate = attempts / window

    score = (
        min(rate / 8, 1) * 35
        + min(attempts / 40, 1) * 20
        + min((attempts / accounts) / 8, 1) * 25
        + min((attempts / ips) / 10, 1) * 20
    )

    if score >= 65:
        return "Brute Force"
    if score >= 30:
        return "Suspicious"
    return "Normal"


def main():
    rng = random.Random(SEED)
    records = []
    seen = set()
    counts = {label: 0 for label in LABELS}

    for _ in range(MAX_CANDIDATES):
        if all(counts[label] >= RECORDS_PER_CLASS for label in LABELS):
            break

        attempts = rng.randint(1, 60)
        window = rng.randint(1, 15)
        accounts = rng.randint(1, min(20, attempts))
        ips = rng.randint(1, min(10, attempts))

        label = classify_behavior(
            attempts, accounts, ips, window
        )

        if counts[label] >= RECORDS_PER_CLASS:
            continue

        rate = round(attempts / window, 2)

        record = (
            attempts,
            accounts,
            ips,
            window,
            rate,
            label,
        )

        feature_key = record[:-1]

        if feature_key in seen:
            continue

        seen.add(feature_key)
        records.append(record)
        counts[label] += 1

    if any(counts[label] != RECORDS_PER_CLASS for label in LABELS):
        raise RuntimeError(
            f"Could not generate required class counts: {counts}"
        )

    df = pd.DataFrame(
        records,
        columns=FEATURES + ["label"]
    )

    if df[FEATURES + ["label"]].isnull().any().any():
        raise ValueError("Missing values detected.")

    if df.duplicated(subset=FEATURES).any():
        raise ValueError("Duplicate feature combinations detected.")

    output_folder = Path(__file__).resolve().parent / "data"
    output_folder.mkdir(parents=True, exist_ok=True)

    output_path = output_folder / "login_activity_dataset_v2.csv"
    df.to_csv(output_path, index=False)

    print("\nNEW DATASET GENERATED SUCCESSFULLY")
    print("Total records:", len(df))
    print("Unique feature combinations:", df[FEATURES].drop_duplicates().shape[0])

    print("\nClass distribution:")
    print(df["label"].value_counts().to_string())

    print("\nFeature ranges:")
    print(df[FEATURES].agg(["min", "max"]).to_string())

    print("\nDuplicate feature combinations:", df.duplicated(subset=FEATURES).sum())
    print("\nSaved at:", output_path)


if __name__ == "__main__":
    main()
