import joblib
import pandas as pd

from app import app

# Load required feature names
feature_names = joblib.load(
    "phishing_rf_76_features.pkl"
)

# Load test dataset
X_test = pd.read_csv("../X_test_refined.csv")

y_test = pd.read_csv(
    "../y_test_refined.csv"
)["status"]

X_test = X_test[feature_names]

# Select one legitimate and one phishing sample
samples = [
    X_test[y_test == 0].iloc[0],
    X_test[y_test == 1].iloc[0]
]

actual_labels = [
    "Legitimate",
    "Phishing"
]

# Test Flask API
with app.test_client() as client:

    for i, sample in enumerate(samples):

        payload = {
            "features": sample.to_dict()
        }

        response = client.post(
            "/predict",
            json=payload
        )

        print("\nTEST SAMPLE:", i + 1)

        print("Actual:", actual_labels[i])

        print("HTTP Status:", response.status_code)

        print("API Response:", response.get_json())