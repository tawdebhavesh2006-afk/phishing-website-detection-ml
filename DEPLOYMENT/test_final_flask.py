import json
import time
import numpy as np
import pandas as pd

from unittest.mock import patch

from app import (
    app,
    model,
    feature_names,
    BASE_DIR
)


client = app.test_client()

start = time.perf_counter()

URL = "https://example.com"

EXPECTED_NORMALIZED_URL = "https://example.com/"

EXPECTED_MODE = "Dynamic local scanning"


print("FINAL DYNAMIC FLASK APPLICATION TEST")
print("=" * 65)


# ==========================================
# 1. VERIFY HOME PAGE
# ==========================================

response = client.get("/")

assert response.status_code == 200

assert "text/html" in response.content_type

print("Home page status:", response.status_code)

print("Home page: PASS")

print("-" * 65)


# ==========================================
# 2. VERIFY REQUIRED ROUTES
# ==========================================

routes = {
    rule.rule
    for rule in app.url_map.iter_rules()
}

required_routes = {
    "/",
    "/predict",
    "/scan"
}

assert required_routes.issubset(routes)

print("Required routes:", sorted(required_routes))

print("Route verification: PASS")

print("-" * 65)


# ==========================================
# 3. LOAD EXISTING TEST DATASET
# ==========================================

X_test = pd.read_csv(
    BASE_DIR.parent / "X_test_refined.csv"
)

y_test = pd.read_csv(
    BASE_DIR.parent / "y_test_refined.csv"
)["status"]

X_test = X_test[feature_names]

assert len(X_test) == len(y_test)

assert X_test.shape[1] == 76

assert len(feature_names) == 76

assert len(set(feature_names)) == 76

assert list(X_test.columns) == list(feature_names)

print("Test dataset shape:", X_test.shape)

print("Feature count:", len(feature_names))

print("Feature order verification: PASS")

print("Dataset compatibility: PASS")

print("-" * 65)


# ==========================================
# 4. VERIFY EXISTING PREDICTION API
# ==========================================

prediction_samples = 0

for actual_class in [0, 1]:

    sample_index = np.flatnonzero(
        y_test.to_numpy() == actual_class
    )[0]

    sample = X_test.iloc[[sample_index]]

    features = {
        name: float(sample.iloc[0][name])
        for name in feature_names
    }

    direct_prediction = int(
        model.predict(sample)[0]
    )

    direct_probabilities = model.predict_proba(
        sample
    )[0]

    response = client.post(
        "/predict",
        json={"features": features}
    )

    assert response.status_code == 200

    assert response.is_json

    result = response.get_json()

    assert result["prediction"] == direct_prediction

    assert np.isclose(
        result["legitimate_probability"],
        direct_probabilities[0]
    )

    assert np.isclose(
        result["phishing_probability"],
        direct_probabilities[1]
    )

    expected_label = (
        "Phishing"
        if direct_prediction == 1
        else "Legitimate"
    )

    assert result["result"] == expected_label

    prediction_samples += 1

    print("Actual class:", actual_class)

    print("API prediction:", result["prediction"])

    print("Classification:", result["result"])

    print(
        "Legitimate probability:",
        round(result["legitimate_probability"] * 100, 2),
        "%"
    )

    print(
        "Phishing probability:",
        round(result["phishing_probability"] * 100, 2),
        "%"
    )

    print("Direct model and API match: PASS")

    print("-" * 65)


# ==========================================
# 5. VERIFY SCAN AND PREDICT CONSISTENCY
# ==========================================

with patch(
    "app.extract_with_timeout",
    return_value={
        "success": True,
        "features": features
    }
) as mock_extraction:

    scan_response = client.post(
        "/scan",
        json={"url": URL}
    )

    print("Input URL:", URL)

    print(
        "Expected normalized URL:",
        EXPECTED_NORMALIZED_URL
    )

    print(
        "Observed extraction call:",
        repr(mock_extraction.call_args)
    )

    mock_extraction.assert_called_once_with(
        EXPECTED_NORMALIZED_URL
    )

assert scan_response.status_code == 200

assert scan_response.is_json

scan_result = scan_response.get_json()

assert scan_result["success"] is True

assert scan_result["url"] == EXPECTED_NORMALIZED_URL

assert scan_result["mode"] == EXPECTED_MODE

assert scan_result["features_extracted"] == 76

assert scan_result["prediction"] == result["prediction"]

assert scan_result["result"] == result["result"]

assert np.isclose(
    scan_result["legitimate_probability"],
    result["legitimate_probability"]
)

assert np.isclose(
    scan_result["phishing_probability"],
    result["phishing_probability"]
)

print("Returned URL:", scan_result["url"])

print("Scanning mode:", scan_result["mode"])

print(
    "Features extracted:",
    scan_result["features_extracted"]
)

print("Scan prediction:", scan_result["prediction"])

print("Scan classification:", scan_result["result"])

print("Normalized extraction forwarding: PASS")

print("Normalized response URL: PASS")

print("Dynamic scanning mode: PASS")

print("Scan API and Predict API consistency: PASS")

print("-" * 65)


# ==========================================
# 6. VERIFY REQUEST SIZE PROTECTION
# ==========================================

large_payload = json.dumps({
    "url": "a" * (70 * 1024)
})

with (

    patch(
        "app.extract_with_timeout"
    ) as mock_extraction,

    patch(
        "app.generate_prediction"
    ) as mock_prediction

):

    response = client.post(
        "/scan",
        data=large_payload,
        content_type="application/json"
    )

    mock_extraction.assert_not_called()

    mock_prediction.assert_not_called()

print("Oversized request status:", response.status_code)

assert response.status_code == 413, (
    "Expected HTTP 413 for oversized request, "
    f"received {response.status_code}"
)

assert response.is_json

assert response.get_json()["success"] is False

assert "prediction" not in response.get_json()

print("Oversized request extraction prevention: PASS")

print("Oversized request prediction prevention: PASS")

print("Request size protection: PASS")

print("-" * 65)


# ==========================================
# 7. VERIFY HTTP METHOD RESTRICTIONS
# ==========================================

assert client.get("/scan").status_code == 405

assert client.get("/predict").status_code == 405

print("GET /scan rejection: PASS")

print("GET /predict rejection: PASS")

print("HTTP method restrictions: PASS")

print("-" * 65)


# ==========================================
# 8. FINAL SUMMARY
# ==========================================

elapsed = time.perf_counter() - start

assert prediction_samples == 2

print("\n" + "=" * 65)

print("FINAL DYNAMIC FLASK VERIFICATION REPORT")

print("=" * 65)

print("Home page: PASS")

print("Required routes: PASS")

print("Dataset compatibility: PASS")

print("Existing prediction API: PASS")

print("Model and API consistency: PASS")

print("Scan and Predict API consistency: PASS")

print("Request size protection: PASS")

print("HTTP method restrictions: PASS")

print("Verification categories: 8")

print("Passed categories: 8")

print("Failed categories: 0")

print("Success rate: 100.00%")

print(
    f"Execution time: {elapsed:.4f} seconds"
)

print("Dataset samples tested:", prediction_samples)

print("Expected feature count:", len(feature_names))

print("Feature order verification: Tested")

print("Normalized extraction forwarding: Tested")

print("Normalized response URL: Tested")

print("Dynamic scanning mode: Tested")

print("Actual model prediction: Executed")

print("Flask test client: Executed")

print("Scan extraction controller: Mocked")

print("External services: Not required")

print("Production code modified: No")

print("Test script updated: Yes")

print("Model modified: No")

print("Dataset modified: No")

print("FINAL DYNAMIC FLASK APPLICATION TEST: PASS")

print("=" * 65)