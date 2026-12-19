import time
import math
import joblib
import sys
import json

from pathlib import Path
from unittest.mock import patch

import extraction_controller as controller

from bounded_subprocess import BoundedProcessResult


# ==========================================
# 1. CONFIGURATION
# ==========================================

BASE_DIR = Path(__file__).resolve().parent

URL = "https://example.com"

start = time.perf_counter()

passed = 0
failed = 0

failed_checks = []


def check(name, condition):

    global passed, failed

    if condition:

        passed += 1

        print(f"{name}: PASS")

    else:

        failed += 1

        failed_checks.append(name)

        print(f"{name}: FAIL")


print("=" * 65)

print("REAL DYNAMIC WORKER CONTROLLER INTEGRATION TEST")

print("=" * 65)


# ==========================================
# 2. LOAD EXPECTED FEATURE NAMES
# ==========================================

feature_names = list(
    joblib.load(
        BASE_DIR / "phishing_rf_76_features.pkl"
    )
)

check(
    "Saved feature count is 76",
    len(feature_names) == 76
)

check(
    "Saved feature names are unique",
    len(set(feature_names)) == 76
)


# ==========================================
# 3. REAL WORKER EXECUTION
# ==========================================

print("\n1. REAL WEBSITE EXTRACTION")

print("-" * 65)

print("Website:", URL)

print("Starting actual worker subprocess...")

extraction_start = time.perf_counter()

result = controller.extract_with_timeout(URL)

extraction_time = (
    time.perf_counter() - extraction_start
)

print(
    f"Extraction time: "
    f"{extraction_time:.4f} seconds"
)

check(
    "Controller returned dictionary",
    isinstance(result, dict)
)

if not isinstance(result, dict):

    result = {}

check(
    "Successful extraction",
    result.get("success") is True
)

check(
    "Exact successful response structure",
    set(result) == {"success", "features"}
)

features = result.get("features")

check(
    "Features returned as dictionary",
    isinstance(features, dict)
)

if not isinstance(features, dict):

    features = {}

check(
    "Exactly 76 extracted features",
    len(features) == 76
)

check(
    "Exact saved feature names",
    set(features) == set(feature_names)
)

check(
    "Correct model feature order",
    list(features) == feature_names
)

check(
    "All values strictly numeric",
    all(
        type(value) in (int, float)
        for value in features.values()
    )
    and len(features) == 76
)

check(
    "All values finite",
    len(features) == 76
    and all(
        type(value) in (int, float)
        and math.isfinite(value)
        for value in features.values()
    )
)

if result.get("success") is not True:

    print(
        "Extraction error:",
        result.get("error")
    )


# ==========================================
# 4. EXTERNAL FEATURE VALIDATION
# ==========================================

print("\n2. EXTERNAL FEATURE VALIDATION")

print("-" * 65)

EXTERNAL_FEATURES = [

    "whois_registered_domain",

    "domain_registration_length",

    "domain_age",

    "dns_record",

    "page_rank"
]


def valid_external(name, minimum, maximum=None):

    value = features.get(name)

    if type(value) not in (int, float):

        return False

    if not math.isfinite(value):

        return False

    if value != int(value):

        return False

    if value < minimum:

        return False

    if maximum is not None and value > maximum:

        return False

    return True


for name in EXTERNAL_FEATURES:

    print(
        f"{name}:",
        features.get(name)
    )


check(
    "Registered domain feature valid",
    valid_external(
        "whois_registered_domain", 0, 0
    )
)

check(
    "Domain registration length valid",
    valid_external(
        "domain_registration_length", 0
    )
)

check(
    "Domain age valid",
    valid_external(
        "domain_age", 0
    )
)

check(
    "DNS feature valid",
    valid_external(
        "dns_record", 0, 1
    )
)

check(
    "PageRank feature valid",
    valid_external(
        "page_rank", 0, 10
    )
)


# ==========================================
# 5. REAL SUBPROCESS TIMEOUT
# ==========================================

print("\n3. REAL SUBPROCESS TIMEOUT TEST")

print("-" * 65)

timeout_start = time.perf_counter()

timeout_result = controller.extract_with_timeout(
    URL,
    timeout=0.001
)

timeout_elapsed = (
    time.perf_counter() - timeout_start
)

print("Timeout response:", timeout_result)

print(
    f"Observed timeout duration: "
    f"{timeout_elapsed:.4f} seconds"
)

check(
    "Real subprocess timeout handled",
    timeout_result == {
        "success": False,
        "error": "Feature extraction timed out."
    }
)

check(
    "Timeout returned no features",
    isinstance(timeout_result, dict)
    and "features" not in timeout_result
)


# ==========================================
# 6. UNSAFE URL REJECTION
# ==========================================

print("\n4. UNSAFE URL REJECTION")

print("-" * 65)

restricted_url = "http://127.0.0.1"

with patch(

    "extraction_controller.run_bounded_subprocess",

    side_effect=AssertionError(
        "Unexpected bounded subprocess execution"
    )

) as mock_worker:

    restricted_result = (
        controller.extract_with_timeout(
            restricted_url
        )
    )

    restricted_worker_calls = (
        mock_worker.call_count
    )

print("Restricted URL:", restricted_url)

print("Restricted response:", restricted_result)

check(
    "Unsafe URL rejected",
    restricted_result == {
        "success": False,
        "error": "Invalid website URL."
    }
)

check(
    "Restricted URL returned no features",
    isinstance(restricted_result, dict)
    and "features" not in restricted_result
)

check(
    "No subprocess calls for restricted URL",
    restricted_worker_calls == 0
)


# ==========================================
# 7. DYNAMIC PUBLIC URL ACCEPTANCE
# ==========================================

print("\n5. DYNAMIC PUBLIC URL ACCEPTANCE")

print("-" * 65)

dynamic_url = "https://example.net"

expected_normalized_url = "https://example.net/"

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

    dynamic_result = (
        controller.extract_with_timeout(
            dynamic_url
        )
    )

    dynamic_worker_calls = (
        mock_dynamic_worker.call_count
    )

    observed_call = mock_dynamic_worker.call_args

    correct_forwarding = (

        observed_call is not None

        and observed_call.args == (

            [
                sys.executable,
                str(controller.WORKER_PATH),
                expected_normalized_url
            ],

        )

        and observed_call.kwargs == {

            "cwd": str(BASE_DIR),

            "timeout": 30
        }
    )

print("Input public URL:", dynamic_url)

print(
    "Expected normalized URL:",
    expected_normalized_url
)

print("Observed subprocess call:", observed_call)

print("Controlled response:", dynamic_result)

check(
    "Dynamic public URL reached worker",
    dynamic_worker_calls == 1
)

check(
    "Correct normalized worker forwarding",
    correct_forwarding
)

check(
    "Controlled extraction failure propagated",
    dynamic_result == mocked_failure
)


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

print("FINAL REAL DYNAMIC WORKER CONTROLLER REPORT")

print("=" * 65)

print("Live website:", URL)

print("Total checks:", total)

print("Passed checks:", passed)

print("Failed checks:", failed)

print(
    f"Success rate: "
    f"{passed / total * 100:.2f}%"
)

print(
    "Extracted features:",
    len(features)
)

print(
    f"Extraction time: "
    f"{extraction_time:.4f} seconds"
)

print("Configured timeout: 0.001 seconds")

print(
    f"Observed timeout duration: "
    f"{timeout_elapsed:.4f} seconds"
)

print(
    f"Total execution time: "
    f"{elapsed:.4f} seconds"
)

print(
    "Subprocess calls for restricted URL:",
    restricted_worker_calls
)

print(
    "Mocked subprocess calls for dynamic URL:",
    dynamic_worker_calls
)

print("Live subprocess execution: Real")

print("Live feature extraction: Not mocked")

print("External services: Live lookup attempted")

print("Actual subprocess timeout: Tested")

print("External feature validation: Tested")

print("Unsafe URL rejection: Tested")

print("Dynamic URL acceptance: Mocked")

print("Normalized URL forwarding: Tested")

print("Controlled failure propagation: Tested")

print("Model invoked: No")

print("Production code modified: No")

print("Test script updated: Yes")

print("Model modified: No")

print("Dataset modified: No")

if failed == 0 and total == 24:

    print(
        "REAL DYNAMIC WORKER CONTROLLER "
        "INTEGRATION: PASS"
    )

else:

    print(
        "REAL DYNAMIC WORKER CONTROLLER "
        "INTEGRATION: FAIL"
    )

    raise SystemExit(1)

print("=" * 65)