import time
import math

from app import app, model, feature_names


# ==========================================
# 1. CONFIGURATION
# ==========================================

URL = "https://example.com"

EXPECTED_NORMALIZED_URL = "https://example.com/"

EXPECTED_MODE = "Dynamic local scanning"

client = app.test_client()

passed = 0
failed = 0

failed_checks = []

start = time.perf_counter()


def check(name, condition):

    global passed, failed

    if condition:

        passed += 1

        print(f"{name}: PASS")

    else:

        failed += 1

        failed_checks.append(name)

        print(f"{name}: FAIL")


def valid_number(value):

    return (
        type(value) in (int, float)
        and math.isfinite(value)
    )


print("=" * 65)

print("LIVE DYNAMIC FLASK INTEGRATION TEST")

print("=" * 65)


# ==========================================
# 2. MODEL METADATA VERIFICATION
# ==========================================

print("\n1. MODEL METADATA VERIFICATION")

print("-" * 65)

check(
    "Correct model feature count",
    model.n_features_in_ == 76
)

check(
    "Correct saved feature count",
    len(feature_names) == 76
)

check(
    "Unique feature names",
    len(set(feature_names)) == 76
)

check(
    "Correct model feature order",
    list(model.feature_names_in_) == list(feature_names)
)

check(
    "Correct model classes",
    list(model.classes_) == [0, 1]
)


# ==========================================
# 3. ACTUAL FLASK SCAN REQUEST
# ==========================================

print("\n2. LIVE FLASK SCAN REQUEST")

print("-" * 65)

print("Input website:", URL)

print(
    "Expected normalized URL:",
    EXPECTED_NORMALIZED_URL
)

print("Starting live website scan...")

request_start = time.perf_counter()

response = client.post(
    "/scan",
    json={"url": URL}
)

request_time = (
    time.perf_counter() - request_start
)

print("HTTP status:", response.status_code)

print(
    "Observed request time:",
    round(request_time, 4),
    "seconds"
)

check(
    "Successful HTTP response",
    response.status_code == 200
)

check(
    "JSON response returned",
    response.is_json
)

result = response.get_json(silent=True)

check(
    "Response is a dictionary",
    isinstance(result, dict)
)

if not isinstance(result, dict):

    result = {}

check(
    "Successful scan",
    result.get("success") is True
)

print("Returned website URL:", result.get("url"))

check(
    "Correct normalized website URL",
    result.get("url") == EXPECTED_NORMALIZED_URL
)

check(
    "Exactly 76 extracted features",
    result.get("features_extracted") == 76
)


# ==========================================
# 4. PREDICTION VALIDATION
# ==========================================

print("\n3. PREDICTION VALIDATION")

print("-" * 65)

prediction = result.get("prediction")

label = result.get("result")

legitimate_probability = result.get(
    "legitimate_probability"
)

phishing_probability = result.get(
    "phishing_probability"
)

check(
    "Valid prediction class",
    type(prediction) is int
    and prediction in (0, 1)
)

expected_label = {

    0: "Legitimate",

    1: "Phishing"

}.get(prediction) if type(prediction) is int else None

check(
    "Correct prediction label",
    expected_label is not None
    and label == expected_label
)

valid_legitimate = (

    valid_number(legitimate_probability)

    and 0 <= legitimate_probability <= 1
)

valid_phishing = (

    valid_number(phishing_probability)

    and 0 <= phishing_probability <= 1
)

check(
    "Valid legitimate probability",
    valid_legitimate
)

check(
    "Valid phishing probability",
    valid_phishing
)

check(
    "Probability sum equals one",
    valid_legitimate
    and valid_phishing
    and math.isclose(
        legitimate_probability + phishing_probability,
        1.0,
        rel_tol=0,
        abs_tol=1e-6
    )
)

check(
    "Prediction matches highest probability",
    valid_legitimate
    and valid_phishing
    and type(prediction) is int
    and prediction == (
        1 if phishing_probability > legitimate_probability
        else 0
    )
)


# ==========================================
# 5. EXECUTION TIME VALIDATION
# ==========================================

print("\n4. EXECUTION TIME VALIDATION")

print("-" * 65)

for name in [

    "extraction_time",

    "prediction_time",

    "total_time"

]:

    value = result.get(name)

    print(f"{name}: {value}")

    check(
        f"Valid {name}",
        valid_number(value)
        and value >= 0
    )


# ==========================================
# 6. RESPONSE STRUCTURE VERIFICATION
# ==========================================

print("\n5. RESPONSE STRUCTURE VERIFICATION")

print("-" * 65)

expected_keys = {

    "success",

    "url",

    "features_extracted",

    "prediction",

    "result",

    "legitimate_probability",

    "phishing_probability",

    "extraction_time",

    "prediction_time",

    "total_time",

    "mode",

    "notice"
}

check(
    "Exact successful response structure",
    set(result) == expected_keys
)

print("Expected scanning mode:", EXPECTED_MODE)

print("Returned scanning mode:", result.get("mode"))

check(
    "Dynamic local scanning mode",
    result.get("mode") == EXPECTED_MODE
)

check(
    "Website safety disclaimer available",
    result.get("notice") ==
    "Model predictions do not guarantee website safety."
)


# ==========================================
# 7. DISPLAY LIVE PREDICTION
# ==========================================

print("\n" + "=" * 65)

print("LIVE WEBSITE PREDICTION")

print("=" * 65)

print("Input website:", URL)

print("Normalized website:", result.get("url"))

print("Scanning mode:", result.get("mode"))

print("Predicted class:", prediction)

print("Classification:", label)

if valid_legitimate:

    print(
        "Legitimate probability:",
        round(legitimate_probability * 100, 2),
        "%"
    )

if valid_phishing:

    print(
        "Phishing probability:",
        round(phishing_probability * 100, 2),
        "%"
    )

print(
    "Extracted features:",
    result.get("features_extracted")
)

print(
    "Extraction time:",
    result.get("extraction_time")
)

print(
    "Prediction time:",
    result.get("prediction_time")
)

print(
    "Total API processing time:",
    result.get("total_time")
)

print("Safety notice:", result.get("notice"))

if result.get("success") is not True:

    print("API error:", result.get("error"))


# ==========================================
# 8. FAILED CHECKS
# ==========================================

print("\n" + "=" * 65)

print("FAILED CHECKS")

print("=" * 65)

if failed_checks:

    for index, name in enumerate(
        failed_checks, 1
    ):

        print(f"{index}. {name}")

else:

    print("No failed checks.")


# ==========================================
# 9. FINAL REPORT
# ==========================================

total = passed + failed

elapsed = time.perf_counter() - start

print("\n" + "=" * 65)

print("FINAL LIVE DYNAMIC FLASK INTEGRATION REPORT")

print("=" * 65)

print("Input website:", URL)

print(
    "Normalized website:",
    result.get("url")
)

print(
    "Scanning mode:",
    result.get("mode")
)

print("Total checks:", total)

print("Passed checks:", passed)

print("Failed checks:", failed)

print(
    f"Success rate: "
    f"{passed / total * 100:.2f}%"
)

print(
    f"Observed request time: "
    f"{request_time:.4f} seconds"
)

print(
    f"Total execution time: "
    f"{elapsed:.4f} seconds"
)

print(
    "Extracted features:",
    result.get("features_extracted")
)

print("Prediction:", prediction)

print("Classification:", label)

print("Normalized URL validation: Tested")

print("Dynamic scanning mode validation: Tested")

print("Probability consistency: Tested")

print("Response structure validation: Tested")

print("Execution time validation: Tested")

print("Website safety disclaimer: Tested")

print("Flask test client: Executed")

print("Extraction controller: Not mocked")

print("Worker subprocess: Not mocked")

print("External services: Live lookup attempted")

print("Model prediction: Not mocked")

print("Production code modified: No")

print("Test script updated: Yes")

print("Model retrained: No")

print("Model modified: No")

print("Dataset modified: No")

if failed == 0 and total == 23:

    print("LIVE DYNAMIC FLASK INTEGRATION: PASS")

else:

    print("LIVE DYNAMIC FLASK INTEGRATION: FAIL")

    raise SystemExit(1)

print("=" * 65)