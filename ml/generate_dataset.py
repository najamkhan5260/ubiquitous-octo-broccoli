import random
from pathlib import Path

import pandas as pd

random.seed(42)

DETECTION_WINDOW_MINUTES = 5
RECORDS_PER_CLASS = 1000


def make_record(failed_attempts, label, max_accounts, max_ips):
    time_window = DETECTION_WINDOW_MINUTES

    return {
        "failed_attempts": failed_attempts,
        "unique_accounts": random.randint(
            1, min(max_accounts, failed_attempts)
        ),
        "unique_source_ips": random.randint(
            1, min(max_ips, failed_attempts)
        ),
        "time_window_minutes": time_window,
        "attempts_per_minute": round(
            failed_attempts / time_window, 2
        ),
        "label": label
    }


def generate_normal():
    attempts = random.randint(1, 2)
    return make_record(attempts, "Normal", 2, 2)


def generate_suspicious():
    attempts = random.randint(3, 9)
    return make_record(attempts, "Suspicious", 5, 3)


def generate_brute_force():
    attempts = random.randint(10, 30)
    return make_record(attempts, "Brute Force", 4, 3)


def main():
    dataset = []

    for _ in range(RECORDS_PER_CLASS):
        dataset.append(generate_normal())

    for _ in range(RECORDS_PER_CLASS):
        dataset.append(generate_suspicious())

    for _ in range(RECORDS_PER_CLASS):
        dataset.append(generate_brute_force())

    random.shuffle(dataset)

    df = pd.DataFrame(dataset)

    project_folder = Path(__file__).resolve().parent.parent
    output_folder = project_folder / "ml" / "data"
    output_folder.mkdir(parents=True, exist_ok=True)

    output_path = output_folder / "login_activity_dataset.csv"
    df.to_csv(output_path, index=False)

    print("\nDATASET GENERATED SUCCESSFULLY!")
    print("Total records:", len(df))

    print("\nClass Distribution:")
    print(df["label"].value_counts())

    print("\nUnique feature combinations:")
    features = [
        "failed_attempts",
        "unique_accounts",
        "unique_source_ips",
        "time_window_minutes",
        "attempts_per_minute"
    ]
    print(df[features].drop_duplicates().shape[0])

    print("\nDataset saved at:")
    print(output_path)


if __name__ == "__main__":
    main()
