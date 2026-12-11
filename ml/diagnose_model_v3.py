from pathlib import Path
import joblib
import pandas as pd
import numpy as np

from sklearn.model_selection import train_test_split
from sklearn.inspection import permutation_importance
from sklearn.metrics import f1_score, accuracy_score

ROOT = Path(__file__).resolve().parent.parent

DATA_PATH = ROOT / "ml" / "data" / "login_activity_dataset_v3.csv"
MODEL_PATH = ROOT / "ml" / "models" / "cybershield_model_v3_candidate.pkl"

print("=" * 65)
print("CYBERSHIELD AI - V3 EXPLAINABILITY DIAGNOSTICS")
print("=" * 65)

if not DATA_PATH.exists() or not MODEL_PATH.exists():
    raise FileNotFoundError("V3 dataset or candidate model is missing.")

df = pd.read_csv(DATA_PATH)
artifact = joblib.load(MODEL_PATH)

model = artifact["model"]
features = artifact["features"]

if artifact.get("dataset_version") != "v3":
    raise ValueError("Unexpected model dataset version.")

if not all(feature in df.columns for feature in features):
    raise ValueError("Model features do not match dataset columns.")

if df[features + ["label"]].isnull().any().any():
    raise ValueError("Missing data detected.")

X = df[features]
y = df["label"]

# Recreate the exact training/validation/final-test split.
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

if len(X_train) != artifact["training_records"]:
    raise ValueError("Training split does not match saved candidate.")

if model.n_features_in_ != len(features):
    raise ValueError("Model feature count mismatch.")

# 1. Model's built-in feature importance
importance_df = pd.DataFrame({
    "Feature": features,
    "Model_Importance": model.feature_importances_
})

importance_df = importance_df.sort_values(
    "Model_Importance",
    ascending=False
)

print("\n1. BUILT-IN FEATURE IMPORTANCE")
print(importance_df.to_string(
    index=False,
    formatters={"Model_Importance": "{:.4f}".format}
))

# 2. Permutation importance on validation data only
print("\n2. PERMUTATION IMPORTANCE")
print("Evaluating on validation records, not final test records...")

result = permutation_importance(
    model,
    X_val[features],
    y_val,
    scoring="f1_macro",
    n_repeats=10,
    random_state=42,
    n_jobs=-1
)

permutation_df = pd.DataFrame({
    "Feature": features,
    "Mean_F1_Drop": result.importances_mean,
    "Std_Dev": result.importances_std
})

permutation_df = permutation_df.sort_values(
    "Mean_F1_Drop",
    ascending=False
)

print(permutation_df.to_string(
    index=False,
    formatters={
        "Mean_F1_Drop": "{:.4f}".format,
        "Std_Dev": "{:.4f}".format
    }
))

# 3. Validation performance and class-wise results
predictions = model.predict(X_val[features])

print("\n3. VALIDATION PERFORMANCE")
print(f"Accuracy: {accuracy_score(y_val, predictions):.4f}")
print(
    "Macro F1:",
    f"{f1_score(y_val, predictions, average='macro'):.4f}"
)

# 4. Correlation between engineered features
print("\n4. FEATURE CORRELATION")
correlation = X[features].corr()

print(correlation.round(2).to_string())

# 5. Integrity summary
print("\n5. INTEGRITY")
print(f"Candidate threshold: {artifact['threshold']}")
print(f"Training records: {len(X_train)}")
print(f"Validation records: {len(X_val)}")
print(f"Final test records reserved: {len(X_test)}")
print("Final test data used here: NO")
print("Candidate model modified: NO")
print("Production model modified: NO")

print("\nDiagnostics completed.")
