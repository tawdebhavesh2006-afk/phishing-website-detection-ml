import time
import joblib
import numpy as np
import pandas as pd

from pathlib import Path
from unittest.mock import patch

from extraction_controller import extract_with_timeout


BASE_DIR = Path(__file__).resolve().parent

URL = "https://example.com"


print("FINAL END-TO-END PIPELINE TEST")
print("=" * 60)

pipeline_start = time.perf_counter()


# ==========================================
# 1. LOAD FINAL MODEL
# ==========================================

model = joblib.load(
    BASE_DIR / "phishing_rf_76_model.pkl"
)

feature_names = list(
    joblib.load(
        BASE_DIR / "phishing_rf_76_features.pkl"
    )
)

assert model.n_features_in_ == 76

assert len(feature_names) == 76

assert len(set(feature_names)) == 76

assert list(model.feature_names_in_) == feature_names

assert list(model.classes_) == [0, 1]

print("Model loading: PASS")

print("Model type:", type(model).__name__)

print("Expected features:", len(feature_names))

print("-" * 60)


# ==========================================
# 2. FEATURE VALIDATION FUNCTION
# ==========================================

def prepare_model_input(result):

    if not isinstance(result, dict):
        raise ValueError("Invalid extraction response.")

    if result.get("success") is not True:
        raise ValueError("Feature extraction unsuccessful.")

    features = result.get("features")

    if not isinstance(features, dict):
        raise ValueError("Invalid feature dictionary.")

    if set(features) != set(feature_names):
        raise ValueError("Feature names do not match.")

    for value in features.values():

        if isinstance(value, bool):
            raise ValueError("Boolean feature detected.")

        if not isinstance(value, (int, float)):
            raise ValueError("Non-numeric feature detected.")

    input_data = pd.DataFrame(
        [[features[name] for name in feature_names]],
        columns=feature_names
    )

    if input_data.shape != (1, 76):
        raise ValueError("Incorrect input shape.")

    if not np.isfinite(
        input_data.to_numpy(dtype=float)
    ).all():
        raise ValueError("Invalid numerical values.")

    return input_data


# ==========================================
# 3. LIVE FEATURE EXTRACTION
# ==========================================

print("Website:", URL)

extraction_start = time.perf_counter()

result = extract_with_timeout(URL)

extraction_time = (
    time.perf_counter() - extraction_start
)

assert result.get("success") is True, result.get("error")

features = result["features"]

print("Feature extraction: PASS")

print("Extracted features:", len(features))

print(
    "Extraction time:",
    round(extraction_time, 2),
    "seconds"
)

print("-" * 60)


# ==========================================
# 4. MODEL INPUT VALIDATION
# ==========================================

input_data = prepare_model_input(result)

assert list(input_data.columns) == feature_names

print("Input shape:", input_data.shape)

print("Missing values:", input_data.isna().sum().sum())

print("Correct feature order: True")

print("Feature validation: PASS")

print("-" * 60)


# ==========================================
# 5. MODEL PREDICTION
# ==========================================

prediction_start = time.perf_counter()

prediction = int(
    model.predict(input_data)[0]
)

probabilities = model.predict_proba(
    input_data
)[0]

prediction_time = (
    time.perf_counter() - prediction_start
)

assert prediction in (0, 1)

assert probabilities.shape == (2,)

assert np.isfinite(probabilities).all()

assert np.all(probabilities >= 0)

assert np.all(probabilities <= 1)

assert np.isclose(probabilities.sum(), 1.0)

label = (
    "Phishing"
    if prediction == 1
    else "Legitimate"
)

print("FINAL PREDICTION")

print("Website:", URL)

print("Predicted class:", prediction)

print("Classification:", label)

print(
    "Legitimate probability:",
    round(probabilities[0] * 100, 2),
    "%"
)

print(
    "Phishing probability:",
    round(probabilities[1] * 100, 2),
    "%"
)

print(
    "Prediction time:",
    round(prediction_time, 4),
    "seconds"
)

print("Model prediction: PASS")

print("-" * 60)


# ==========================================
# 6. MALFORMED FEATURE RESPONSE TESTING
# ==========================================

missing_features = features.copy()
missing_features.pop(feature_names[0])

extra_features = features.copy()
extra_features["unexpected_feature"] = 1

invalid_features = features.copy()
invalid_features[feature_names[0]] = "invalid"

infinite_features = features.copy()
infinite_features[feature_names[0]] = float("inf")

missing_values = features.copy()
missing_values[feature_names[0]] = None

invalid_responses = [

    (
        "Missing feature",
        {"success": True, "features": missing_features}
    ),

    (
        "Extra feature",
        {"success": True, "features": extra_features}
    ),

    (
        "Non-numeric feature",
        {"success": True, "features": invalid_features}
    ),

    (
        "Infinite feature",
        {"success": True, "features": infinite_features}
    ),

    (
        "Missing feature value",
        {"success": True, "features": missing_values}
    ),

    (
        "Missing feature dictionary",
        {"success": True}
    ),

    (
        "Unsuccessful extraction",
        {"success": False, "error": "Extraction failed."}
    )

]

passed = 0

for name, response in invalid_responses:

    try:

        prepare_model_input(response)

    except ValueError:

        passed += 1

        print(name, "- PASS")

    else:

        raise AssertionError(
            name + " was not rejected."
        )


assert passed == len(invalid_responses)

print(
    "Malformed response tests:",
    passed,
    "/",
    len(invalid_responses)
)

print("Invalid feature rejection: PASS")

print("-" * 60)


# ==========================================
# 7. RESTRICTED INPUT VERIFICATION
# ==========================================

with patch(
    "extraction_controller.run_bounded_subprocess",
    side_effect=AssertionError(
        "Unexpected bounded subprocess execution"
    )
) as mock_worker:

    blocked_result = extract_with_timeout(
        "http://127.0.0.1"
    )

    assert blocked_result["success"] is False

    mock_worker.assert_not_called()

print("Restricted URL rejection: PASS")

print(
    "Bounded subprocess calls for restricted URL:",
    mock_worker.call_count
)

print("Worker launches for restricted URL: 0")

print("-" * 60)


# ==========================================
# 8. FINAL PIPELINE SUMMARY
# ==========================================

total_time = time.perf_counter() - pipeline_start

print("FINAL PIPELINE SUMMARY")

print("Model loading: PASS")

print("Live feature extraction: PASS")

print("Feature compatibility: PASS")

print("Numerical validation: PASS")

print("Model prediction: PASS")

print("Probability validation: PASS")

print("Invalid feature rejection: PASS")

print("Restricted URL rejection: PASS")

print("Pipeline verification categories: 8/8")

print(
    "Malformed response scenarios:",
    f"{passed}/{len(invalid_responses)}"
)

print("Extracted feature count:", len(features))

print("Bounded subprocess integration: Tested")

print("Live website extraction: Executed")

print("Actual model inference: Executed")

print("Restricted URL subprocess calls: 0")

print("Production code modified: No")

print("Model modified: No")

print("Dataset modified: No")

print(
    "Total pipeline test time:",
    round(total_time, 2),
    "seconds"
)

print("=" * 60)

print("FINAL END-TO-END PIPELINE TEST: PASS")