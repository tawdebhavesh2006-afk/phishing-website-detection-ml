import sys
import json
import math
import joblib

from pathlib import Path
from contextlib import redirect_stdout

from url_validation import normalize_url


# ==========================================
# 1. CONFIGURATION
# ==========================================

BASE_DIR = Path(__file__).resolve().parent

FEATURES_PATH = (
    BASE_DIR / "phishing_rf_76_features.pkl"
)

EXPECTED_FEATURE_COUNT = 76


# ==========================================
# 2. LOAD EXPECTED FEATURE NAMES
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
# 3. STRICT FEATURE VALIDATION
# ==========================================

def validate_features(
    features,
    expected_features
):

    # Validate extraction result type.

    if not isinstance(features, dict):

        return {
            "success": False,
            "error": "Feature extraction failed."
        }

    # Validate feature count.

    if len(features) != EXPECTED_FEATURE_COUNT:

        return {
            "success": False,
            "error": "Incorrect feature count."
        }

    # Validate feature name types.

    if not all(
        type(name) is str
        for name in features
    ):

        return {
            "success": False,
            "error": "Invalid feature names."
        }

    # Verify exact saved feature names.

    if set(features) != set(expected_features):

        return {
            "success": False,
            "error": "Incorrect feature names."
        }

    clean_features = {}

    # Preserve the trained model feature order.

    for name in expected_features:

        value = features[name]

        # Reject Boolean values, strings,
        # bytes and other non-numeric objects.

        if type(value) not in (int, float):

            return {
                "success": False,
                "error": "Invalid feature value."
            }

        try:

            numeric_value = float(value)

        except (ValueError, TypeError, OverflowError):

            return {
                "success": False,
                "error": "Invalid feature value."
            }

        # Reject NaN and infinity.

        if not math.isfinite(numeric_value):

            return {
                "success": False,
                "error": "Invalid feature value."
            }

        clean_features[name] = numeric_value

    return {
        "success": True,
        "features": clean_features
    }


# ==========================================
# 4. MAIN EXTRACTION WORKER
# ==========================================

def main():

    try:

        # Validate command-line arguments.

        if len(sys.argv) != 2:

            return {
                "success": False,
                "error": "Invalid worker arguments."
            }

        raw_url = sys.argv[1]

        # Independently normalize and validate
        # the supplied website URL.

        try:

            url = normalize_url(raw_url)

        except (ValueError, TypeError, OverflowError):

            return {
                "success": False,
                "error": "Invalid website URL."
            }

        # Keep diagnostic messages separate
        # from the final JSON response.

        with redirect_stdout(sys.stderr):

            expected_features = (
                load_expected_features()
            )

            from feature_extraction import (
                extract_basic_features
            )

            # Extract features using the existing
            # secure network request implementation.

            features = extract_basic_features(url)

        # Strictly validate extracted features.

        return validate_features(
            features,
            expected_features
        )

    except Exception:

        return {
            "success": False,
            "error": "An extraction error occurred."
        }


# ==========================================
# 5. JSON OUTPUT
# ==========================================

if __name__ == "__main__":

    result = main()

    print(
        json.dumps(
            result,
            allow_nan=False
        )
    )