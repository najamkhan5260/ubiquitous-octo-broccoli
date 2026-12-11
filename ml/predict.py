from pathlib import Path

import joblib
import numpy as np
import pandas as pd


# ==========================================
# CYBERSHIELD AI - V3 ML PREDICTION ENGINE
# ==========================================

PROJECT_FOLDER = Path(__file__).resolve().parent.parent

MODEL_PATH = (
    PROJECT_FOLDER
    / "ml"
    / "models"
    / "cybershield_model_v3_candidate.pkl"
)

EXPECTED_FEATURES = [
    "failed_attempts",
    "unique_accounts",
    "unique_source_ips",
    "time_window_minutes",
    "attempts_per_minute",
    "attempts_per_account",
    "attempts_per_ip",
    "accounts_per_ip"
]

EXPECTED_CLASSES = {
    "Brute Force",
    "Normal",
    "Suspicious"
}

# Load and validate V3 candidate.
if not MODEL_PATH.is_file():
    raise FileNotFoundError("V3 candidate model file not found.")

_model_data = joblib.load(MODEL_PATH)

if not isinstance(_model_data, dict):
    raise ValueError("Invalid V3 model artifact.")

model = _model_data["model"]
FEATURES = _model_data["features"]
THRESHOLD = float(_model_data["threshold"])

if FEATURES != EXPECTED_FEATURES:
    raise ValueError("V3 feature configuration mismatch.")

if model.n_features_in_ != len(EXPECTED_FEATURES):
    raise ValueError("V3 model input feature count mismatch.")

if set(model.classes_) != EXPECTED_CLASSES:
    raise ValueError("V3 model class configuration mismatch.")

if not 0 < THRESHOLD < 1:
    raise ValueError("Invalid V3 Suspicious threshold.")

if _model_data.get("dataset_version") != "v3":
    raise ValueError("Loaded model is not a V3 artifact.")


def predict_login_activity(activity):
    """
    Predict login activity using the V3 ExtraTrees model.

    Suspicious classification uses the threshold selected
    on the V3 validation dataset.
    """

    try:
        if not isinstance(activity, dict):
            raise ValueError("Activity must be a dictionary.")

        missing = [
            feature for feature in FEATURES
            if feature not in activity
        ]

        if missing:
            raise ValueError(
                "Missing required features: " + ", ".join(missing)
            )

        values = {}

        for feature in FEATURES:
            value = float(activity[feature])

            if not np.isfinite(value):
                raise ValueError(
                    f"Invalid numeric value for {feature}."
                )

            if value < 0:
                raise ValueError(
                    f"Negative value not allowed for {feature}."
                )

            values[feature] = value

        if values["time_window_minutes"] <= 0:
            raise ValueError("Time window must be greater than zero.")

        input_data = pd.DataFrame(
            [values],
            columns=FEATURES
        )

        probabilities = model.predict_proba(input_data)[0]
        scores = dict(zip(model.classes_, probabilities))

        # Match the threshold decision logic used during V3 training.
        if scores["Suspicious"] >= THRESHOLD:
            prediction = "Suspicious"
        else:
            prediction = max(
                ["Brute Force", "Normal"],
                key=lambda label: scores[label]
            )

        confidence = float(scores[prediction]) * 100

        return {
            "status": "success",
            "prediction": prediction,
            "confidence": round(confidence, 2),
            "suspicious_probability": round(
                float(scores["Suspicious"]) * 100, 2
            ),
            "threshold": THRESHOLD,
            "model_version": "V3",
            "synthetic_data": True
        }

    except Exception as error:
        return {
            "status": "error",
            "message": str(error)
        }
