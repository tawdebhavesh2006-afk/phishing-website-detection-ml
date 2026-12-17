import sys
import json
import math
import joblib
import subprocess

from pathlib import Path

from url_validation import normalize_url

from bounded_subprocess import (
    run_bounded_subprocess,
    validate_timeout,
    InvalidTimeoutError,
    OutputLimitExceededError,
    InvalidOutputEncodingError,
    SubprocessReadError,
    SubprocessCleanupError
)


# ==========================================
# 1. CONFIGURATION
# ==========================================

BASE_DIR = Path(__file__).resolve().parent

WORKER_PATH = (
    BASE_DIR / "extraction_worker.py"
)

FEATURES_PATH = (
    BASE_DIR / "phishing_rf_76_features.pkl"
)

EXTRACTION_TIMEOUT = 30

EXPECTED_FEATURE_COUNT = 76

MAX_RESPONSE_LENGTH = 65536


# ==========================================
# 2. CONTROLLED ERROR RESPONSE
# ==========================================

def invalid_worker_response():

    return {
        "success": False,
        "error": "Invalid worker response."
    }


# ==========================================
# 3. LOAD EXPECTED FEATURE NAMES
# ==========================================

def load_expected_features():

    feature_names = list(
        joblib.load(FEATURES_PATH)
    )

    if len(feature_names) != EXPECTED_FEATURE_COUNT:

        raise ValueError(
            "Incorrect saved feature count."
        )

    if not all(
        type(name) is str and name
        for name in feature_names
    ):

        raise ValueError(
            "Invalid saved feature names."
        )

    if len(set(feature_names)) != EXPECTED_FEATURE_COUNT:

        raise ValueError(
            "Duplicate saved feature names."
        )

    return feature_names


# ==========================================
# 4. STRICT JSON VALIDATION
# ==========================================

def reject_duplicate_keys(pairs):

    result = {}

    for key, value in pairs:

        if key in result:

            raise ValueError(
                "Duplicate JSON key."
            )

        result[key] = value

    return result


def reject_invalid_constant(value):

    raise ValueError(
        "Invalid JSON numeric constant."
    )


# ==========================================
# 5. VALIDATE WORKER RESPONSE
# ==========================================

def validate_worker_response(result):

    # Validate response type.

    if not isinstance(result, dict):

        return invalid_worker_response()

    # Require an actual Boolean value.

    success = result.get("success")

    if type(success) is not bool:

        return invalid_worker_response()

    # --------------------------------------
    # A. VALIDATE FAILURE RESPONSE
    # --------------------------------------

    if success is False:

        if set(result) != {"success", "error"}:

            return invalid_worker_response()

        error = result.get("error")

        if type(error) is not str:

            return invalid_worker_response()

        if not error.strip():

            return invalid_worker_response()

        if len(error) > 500:

            return invalid_worker_response()

        if any(
            ord(character) < 32
            or ord(character) == 127
            for character in error
        ):

            return invalid_worker_response()

        return {
            "success": False,
            "error": error
        }

    # --------------------------------------
    # B. VALIDATE SUCCESS RESPONSE
    # --------------------------------------

    if set(result) != {"success", "features"}:

        return invalid_worker_response()

    features = result.get("features")

    if not isinstance(features, dict):

        return invalid_worker_response()

    if len(features) != EXPECTED_FEATURE_COUNT:

        return invalid_worker_response()

    if not all(
        type(name) is str
        for name in features
    ):

        return invalid_worker_response()

    expected_features = load_expected_features()

    if set(features) != set(expected_features):

        return invalid_worker_response()

    # --------------------------------------
    # C. VALIDATE FEATURE VALUES
    # --------------------------------------

    clean_features = {}

    for name in expected_features:

        value = features[name]

        if type(value) not in (int, float):

            return invalid_worker_response()

        try:

            numeric_value = float(value)

        except (
            ValueError,
            TypeError,
            OverflowError
        ):

            return invalid_worker_response()

        if not math.isfinite(numeric_value):

            return invalid_worker_response()

        clean_features[name] = numeric_value

    # Return validated features in model order.

    return {
        "success": True,
        "features": clean_features
    }


# ==========================================
# 6. EXTRACTION CONTROLLER
# ==========================================

def extract_with_timeout(
    url,
    timeout=EXTRACTION_TIMEOUT
):

    # --------------------------------------
    # A. VALIDATE AND NORMALIZE URL INPUT
    # --------------------------------------

    if not isinstance(url, str):

        return {
            "success": False,
            "error": "Invalid URL input."
        }

    try:

        url = normalize_url(url)

    except (
        ValueError,
        TypeError,
        OverflowError
    ):

        return {
            "success": False,
            "error": "Invalid website URL."
        }

    # --------------------------------------
    # B. VALIDATE TIMEOUT BEFORE LAUNCH
    # --------------------------------------

    try:

        timeout = validate_timeout(timeout)

    except InvalidTimeoutError:

        return {
            "success": False,
            "error": "Invalid extraction timeout."
        }

    try:

        # ----------------------------------
        # C. EXECUTE BOUNDED SUBPROCESS
        # ----------------------------------

        completed_process = run_bounded_subprocess(
            [
                sys.executable,
                str(WORKER_PATH),
                url
            ],
            cwd=str(BASE_DIR),
            timeout=timeout
        )

        # ----------------------------------
        # D. VALIDATE WORKER EXIT STATUS
        # ----------------------------------

        if completed_process.returncode != 0:

            return {
                "success": False,
                "error": "Extraction worker failed."
            }

        # ----------------------------------
        # E. VALIDATE WORKER OUTPUT
        # ----------------------------------

        stdout = completed_process.stdout

        if type(stdout) is not str:

            return invalid_worker_response()

        # Preserve existing response length
        # validation as an additional safeguard.

        if len(stdout) > MAX_RESPONSE_LENGTH:

            return invalid_worker_response()

        # ----------------------------------
        # F. STRICT JSON PARSING
        # ----------------------------------

        result = json.loads(
            stdout.strip(),
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=reject_invalid_constant
        )

        # ----------------------------------
        # G. VALIDATE WORKER RESPONSE
        # ----------------------------------

        return validate_worker_response(result)

    # --------------------------------------
    # H. TIMEOUT HANDLING
    # --------------------------------------

    except subprocess.TimeoutExpired:

        return {
            "success": False,
            "error": "Feature extraction timed out."
        }

    # --------------------------------------
    # I. OUTPUT LIMIT AND ENCODING FAILURES
    # --------------------------------------

    except (
        OutputLimitExceededError,
        InvalidOutputEncodingError
    ):

        return invalid_worker_response()

    # --------------------------------------
    # J. SUBPROCESS RESOURCE FAILURES
    # --------------------------------------

    except (
        SubprocessReadError,
        SubprocessCleanupError
    ):

        return {
            "success": False,
            "error": "Unable to complete feature extraction."
        }

    # --------------------------------------
    # K. EXISTING ERROR HANDLING
    # --------------------------------------

    except (
        OSError,
        ValueError,
        TypeError,
        OverflowError,
        RecursionError
    ):

        return {
            "success": False,
            "error": "Unable to complete feature extraction."
        }

    # --------------------------------------
    # L. UNEXPECTED CONTROLLER FAILURE
    # --------------------------------------

    except Exception:

        return {
            "success": False,
            "error": "Unable to complete feature extraction."
        }