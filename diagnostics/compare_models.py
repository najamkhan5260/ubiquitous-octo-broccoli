import joblib
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

df = pd.read_csv("ml/data/login_activity_dataset.csv")

features = [
    "failed_attempts",
    "unique_accounts",
    "unique_source_ips",
    "time_window_minutes",
    "attempts_per_minute"
]

unique_data = df[features + ["label"]].drop_duplicates()

_, test_data = train_test_split(
    unique_data,
    test_size=0.20,
    random_state=42,
    stratify=unique_data["label"]
)

X = test_data[features]
y = test_data["label"]

labels = ["Brute Force", "Normal", "Suspicious"]

print("Unique test combinations:", len(test_data))
print("\nTest distribution:")
print(y.value_counts())

models = [
    ("ACTIVE", "ml/models/cybershield_model.pkl"),
    ("CANDIDATE", "ml/models/cybershield_model_candidate.pkl")
]

for name, path in models:
    data = joblib.load(path)
    model = data["model"]

    predictions = model.predict(X[data["features"]])

    print("\n==========", name, "MODEL ==========")
    print("Accuracy:", round(accuracy_score(y, predictions), 4))
    print(classification_report(
        y, predictions, labels=labels, zero_division=0
    ))
    print("Confusion Matrix:")
    print(confusion_matrix(y, predictions, labels=labels))
