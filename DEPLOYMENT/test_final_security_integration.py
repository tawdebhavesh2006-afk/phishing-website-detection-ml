import time
import joblib
import numpy as np
import pandas as pd

from pathlib import Path
from unittest.mock import patch

from extraction_controller import extract_with_timeout

from bounded_subprocess import BoundedProcessResult


BASE_DIR = Path(__file__).resolve().parent

URL = "https://example.com"

test_start = time.perf_counter()


print("FINAL DYNAMIC SECURITY INTEGRATION TEST")
print("=" * 65)


# ==========================================
# 1. LOAD MODEL AND FEATURE NAMES
# ==========================================

model = joblib.load(
    BASE_DIR / "phishing_rf_76_model.pkl"
)

feature_names = list(
    joblib.load(
        BASE_DIR / "phishing_rf_76_features.pkl"
    )
)

assert len(feature_names) == 76

assert len(set(feature_names)) == 76

assert model.n_features_in_ == 76

assert list(model.feature_names_in_) == feature_names

assert list(model.classes_) == [0, 1]

print("Model loading: PASS")

print("Expected features:", len(feature_names))

print("Model feature order: PASS")

print("-" * 65)


# ==========================================
# 2. LIVE PUBLIC WEBSITE EXTRACTION
# ==========================================

start_time = time.perf_counter()

result = extract_with_timeout(URL)

elapsed_time = time.perf_counter() - start_time

assert isinstance(result, dict)

assert result["success"] is True, result.get("error")

features = result["features"]

assert isinstance(features, dict)

assert len(features) == 76

print("Website:", URL)

print("Live public website extraction: PASS")

print("Extracted features:", len(features))

print(
    "Extraction time:",
    round(elapsed_time, 2),
    "seconds"
)

print("-" * 65)


# ==========================================
# 3. EXACT FEATURE VALIDATION
# ==========================================

missing_features = [
    name for name in feature_names
    if name not in features
]

extra_features = [
    name for name in features
    if name not in feature_names
]

assert not missing_features

assert not extra_features

assert all(
    type(value) in (int, float)
    for value in features.values()
)

input_data = pd.DataFrame(
    [[features[name] for name in feature_names]],
    columns=feature_names
)

assert input_data.shape == (1, 76)

assert list(input_data.columns) == feature_names

assert input_data.notna().all().all()

assert np.isfinite(
    input_data.to_numpy(dtype=float)
).all()

print("Missing features:", missing_features)

print("Extra features:", extra_features)

print("Input shape:", input_data.shape)

print("Feature validation: PASS")

print("-" * 65)


# ==========================================
# 4. RANDOM FOREST PREDICTION
# ==========================================

prediction = int(
    model.predict(input_data)[0]
)

probabilities = model.predict_proba(
    input_data
)[0]

assert prediction in (0, 1)

assert probabilities.shape == (2,)

assert np.isfinite(probabilities).all()

assert np.all(probabilities >= 0)

assert np.all(probabilities <= 1)

assert np.isclose(
    probabilities.sum(),
    1.0,
    rtol=0,
    atol=1e-6
)

assert prediction == int(
    model.classes_[np.argmax(probabilities)]
)

label = (
    "Phishing"
    if prediction == 1
    else "Legitimate"
)

print("Website:", URL)

print("Predicted class:", prediction)

print("Prediction:", label)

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

print("Model compatibility: PASS")

print("Prediction probability consistency: PASS")

print("-" * 65)


# ==========================================
# 5. ACTUAL TIMEOUT PROTECTION
# ==========================================

start_time = time.perf_counter()

timeout_result = extract_with_timeout(
    URL,
    timeout=0.1
)

timeout_elapsed = time.perf_counter() - start_time

assert timeout_result["success"] is False

assert timeout_result["error"] == (
    "Feature extraction timed out."
)

assert "features" not in timeout_result

print("Configured timeout: 0.1 seconds")

print(
    "Observed return time:",
    round(timeout_elapsed, 4),
    "seconds"
)

print("Timeout protection: PASS")

print("-" * 65)


# ==========================================
# 6. RESTRICTED URL PROTECTION
# ==========================================

restricted_urls = [

    "http://localhost",

    "http://127.0.0.1",

    "http://192.168.1.1",

    "http://10.0.0.1",

    "http://169.254.169.254",

    "http://[::1]",

    "ftp://example.com",

    "https://example.com:8080",

    "https://server.internal",

    "",

    None
]

passed = 0

with patch(

    "extraction_controller.run_bounded_subprocess",

    side_effect=AssertionError(
        "Unexpected bounded subprocess execution"
    )

) as mock_worker:

    for url in restricted_urls:

        blocked_result = extract_with_timeout(url)

        assert blocked_result["success"] is False

        assert "features" not in blocked_result

        mock_worker.assert_not_called()

        passed += 1

        print("Rejected:", repr(url), "- PASS")

    mock_worker.assert_not_called()


assert passed == len(restricted_urls)

assert len(restricted_urls) == 11

restricted_worker_calls = mock_worker.call_count

print(
    "Restricted input tests:",
    f"{passed}/{len(restricted_urls)}"
)

print(
    "Bounded subprocess calls for rejected inputs:",
    restricted_worker_calls
)

print("Worker launches for rejected inputs: 0")

print("Restricted URL protection: PASS")

print("-" * 65)


# ==========================================
# 7. DYNAMIC PUBLIC URL ACCEPTANCE
# ==========================================

import sys
import json

from extraction_controller import WORKER_PATH


dynamic_url = "https://google.com"

expected_normalized_url = "https://google.com/"

mocked_failure = {
    "success": False,
    "error": "Feature extraction failed."
}

mocked_process_result = BoundedProcessResult(

    returncode=0,

    stdout=json.dumps(mocked_failure),

    stderr=""
)

with patch(

    "extraction_controller.run_bounded_subprocess",

    return_value=mocked_process_result

) as mock_dynamic_worker:

    dynamic_result = extract_with_timeout(
        dynamic_url
    )

    mock_dynamic_worker.assert_called_once_with(

        [
            sys.executable,
            str(WORKER_PATH),
            expected_normalized_url
        ],

        cwd=str(BASE_DIR),

        timeout=30
    )

    assert dynamic_result == mocked_failure

    assert "features" not in dynamic_result

    dynamic_worker_calls = (
        mock_dynamic_worker.call_count
    )

    print("Input public URL:", dynamic_url)

    print(
        "Expected normalized URL:",
        expected_normalized_url
    )

    print(
        "Observed subprocess call:",
        mock_dynamic_worker.call_args
    )

print(
    "Dynamic URL subprocess calls:",
    dynamic_worker_calls
)

print("Dynamic public URL acceptance: PASS")

print("Normalized worker forwarding: PASS")

print("Controlled failure propagation: PASS")

print("-" * 65)


# ==========================================
# 8. FINAL SECURITY INTEGRATION REPORT
# ==========================================

total_time = time.perf_counter() - test_start

print("=" * 65)

print("FINAL DYNAMIC SECURITY INTEGRATION REPORT")

print("=" * 65)

print("Model loading: PASS")

print("Live public website extraction: PASS")

print("Feature validation: PASS")

print("Model compatibility: PASS")

print("Timeout protection: PASS")

print("Restricted URL protection: PASS")

print("Dynamic public URL acceptance: PASS")

print("Security integration categories: 7/7")

print(
    "Restricted URL scenarios:",
    f"{passed}/{len(restricted_urls)}"
)

print("Dynamic public URL scenarios: 1/1")

print("Extracted feature count:", len(features))

print("Missing feature count:", len(missing_features))

print("Extra feature count:", len(extra_features))

print("Live website extraction: Executed")

print("Actual model inference: Executed")

print("Actual bounded subprocess integration: Tested")

print("Actual timeout protection: Tested")

print("Configured timeout: 0.1 seconds")

print(
    "Observed timeout return time:",
    round(timeout_elapsed, 4),
    "seconds"
)

print(
    "Bounded subprocess calls for rejected inputs:",
    restricted_worker_calls
)

print(
    "Mocked subprocess calls for dynamic URL:",
    dynamic_worker_calls
)

print("Normalized URL forwarding: Tested")

print("Controlled failure propagation: Tested")

print("Dynamic acceptance subprocess: Mocked")

print("Production code modified: No")

print("Test script updated: Yes")

print("Model modified: No")

print("Dataset modified: No")

print(
    "Total security integration test time:",
    round(total_time, 4),
    "seconds"
)

print("FINAL DYNAMIC SECURITY INTEGRATION TEST: PASS")

print("=" * 65)