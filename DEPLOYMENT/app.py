import time
import joblib
import pandas as pd
import numpy as np

from pathlib import Path
from flask import Flask, request, jsonify, render_template
from werkzeug.exceptions import RequestEntityTooLarge

from extraction_controller import extract_with_timeout
from url_validation import normalize_url


app = Flask(__name__)

app.config["MAX_CONTENT_LENGTH"] = 64 * 1024


# --------------------------------------------------
# 1. LOAD FINAL 76-FEATURE RANDOM FOREST MODEL
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent

model = joblib.load(
    BASE_DIR / "phishing_rf_76_model.pkl"
)

feature_names = list(
    joblib.load(
        BASE_DIR / "phishing_rf_76_features.pkl"
    )
)

EXPECTED_FEATURE_COUNT = 76

MAX_ERROR_LENGTH = 500

PROBABILITY_TOLERANCE = 1e-6


assert len(feature_names) == EXPECTED_FEATURE_COUNT

assert len(set(feature_names)) == EXPECTED_FEATURE_COUNT

assert model.n_features_in_ == EXPECTED_FEATURE_COUNT

assert list(model.feature_names_in_) == feature_names

assert list(model.classes_) == [0, 1]


print("Model loaded successfully!")

print("Number of features:", len(feature_names))

print("Feature order verified successfully!")

print("URL scanning mode: Dynamic local scanning")


# --------------------------------------------------
# 2. SHARED FEATURE VALIDATION FUNCTION
# --------------------------------------------------

def prepare_model_input(features):

    if not isinstance(features, dict):

        raise ValueError(
            "Invalid feature dictionary."
        )

    if set(features) != set(feature_names):

        raise ValueError(
            "Feature names do not match."
        )

    for value in features.values():

        if type(value) not in (int, float):

            raise ValueError(
                "Invalid numeric feature detected."
            )

    input_data = pd.DataFrame(
        [[features[name] for name in feature_names]],
        columns=feature_names
    )

    if input_data.shape != (
        1, EXPECTED_FEATURE_COUNT
    ):

        raise ValueError(
            "Incorrect input shape."
        )

    if not np.isfinite(
        input_data.to_numpy(dtype=float)
    ).all():

        raise ValueError(
            "Invalid numerical values."
        )

    return input_data


# --------------------------------------------------
# 3. STRICT EXTRACTION RESPONSE VALIDATION
# --------------------------------------------------

def validate_extraction_response(response):

    if not isinstance(response, dict):

        raise ValueError(
            "Invalid extraction response."
        )

    success = response.get("success")

    if type(success) is not bool:

        raise ValueError(
            "Invalid extraction success indicator."
        )

    if success is True:

        if set(response) != {
            "success",
            "features"
        }:

            raise ValueError(
                "Invalid successful extraction structure."
            )

        return response

    if set(response) != {
        "success",
        "error"
    }:

        raise ValueError(
            "Invalid failed extraction structure."
        )

    error = response["error"]

    if type(error) is not str:

        raise ValueError(
            "Invalid extraction error type."
        )

    if not error.strip():

        raise ValueError(
            "Empty extraction error."
        )

    if len(error) > MAX_ERROR_LENGTH:

        raise ValueError(
            "Extraction error exceeds maximum length."
        )

    if any(
        ord(character) < 32
        or ord(character) == 127
        for character in error
    ):

        raise ValueError(
            "Invalid extraction error characters."
        )

    return response


# --------------------------------------------------
# 4. SHARED MODEL PREDICTION FUNCTION
# --------------------------------------------------

def generate_prediction(input_data):

    raw_predictions = model.predict(
        input_data
    )

    # Validate complete prediction output.

    if not isinstance(
        raw_predictions, np.ndarray
    ):

        raise ValueError(
            "Invalid prediction output type."
        )

    if raw_predictions.shape != (1,):

        raise ValueError(
            "Invalid prediction output shape."
        )

    if raw_predictions.dtype.kind not in (
        "i", "u", "f"
    ):

        raise ValueError(
            "Invalid prediction data type."
        )

    raw_prediction = raw_predictions[0]

    if not np.isfinite(raw_prediction):

        raise ValueError(
            "Invalid model prediction."
        )

    if raw_prediction not in (0, 1):

        raise ValueError(
            "Invalid model prediction."
        )

    # Convert only after validation.

    prediction = int(raw_prediction)

    # Validate complete probability output.

    raw_probabilities = model.predict_proba(
        input_data
    )

    if not isinstance(
        raw_probabilities, np.ndarray
    ):

        raise ValueError(
            "Invalid probability output type."
        )

    if raw_probabilities.shape != (1, 2):

        raise ValueError(
            "Invalid probability shape."
        )

    if raw_probabilities.dtype.kind not in (
        "i", "u", "f"
    ):

        raise ValueError(
            "Invalid probability data type."
        )

    probabilities = raw_probabilities[0]

    if not np.isfinite(probabilities).all():

        raise ValueError(
            "Invalid probability values."
        )

    if not np.all(probabilities >= 0):

        raise ValueError(
            "Invalid probability values."
        )

    if not np.all(probabilities <= 1):

        raise ValueError(
            "Invalid probability values."
        )

    if not np.isclose(
        probabilities.sum(dtype=np.float64),
        1.0,
        rtol=0.0,
        atol=PROBABILITY_TOLERANCE
    ):

        raise ValueError(
            "Invalid probability total."
        )

    # Verify prediction and probability consistency.

    expected_prediction = int(
        model.classes_[
            np.argmax(probabilities)
        ]
    )

    if prediction != expected_prediction:

        raise ValueError(
            "Prediction and probabilities do not match."
        )

    result = (
        "Phishing"
        if prediction == 1
        else "Legitimate"
    )

    return {

        "prediction": prediction,

        "result": result,

        "legitimate_probability": float(
            probabilities[0]
        ),

        "phishing_probability": float(
            probabilities[1]
        )
    }


# --------------------------------------------------
# 5. HOME PAGE
# --------------------------------------------------

@app.route("/", methods=["GET"])
def home():

    return render_template("index.html")


# --------------------------------------------------
# 6. FEATURE-BASED PREDICTION API
# --------------------------------------------------

@app.route("/predict", methods=["POST"])
def predict():

    try:

        data = request.get_json(silent=True)

        if not isinstance(data, dict):

            return jsonify({

                "error": "Please provide a JSON object."

            }), 400

        features = data.get("features")

        if not isinstance(features, dict):

            return jsonify({

                "error": "Input must contain a features object."

            }), 400

        missing_features = [
            name for name in feature_names
            if name not in features
        ]

        extra_features = [
            name for name in features
            if name not in feature_names
        ]

        if missing_features or extra_features:

            return jsonify({

                "error": "Feature mismatch",

                "missing_features": missing_features,

                "extra_features": extra_features

            }), 400

        input_data = prepare_model_input(
            features
        )

    except (ValueError, TypeError, OverflowError):

        return jsonify({

            "error": "Invalid feature values."

        }), 400

    except RequestEntityTooLarge:

        raise

    except Exception:

        app.logger.exception(
            "Feature validation failed"
        )

        return jsonify({

            "error": "An internal prediction error occurred."

        }), 500

    try:

        prediction_result = generate_prediction(
            input_data
        )

        return jsonify(prediction_result)

    except Exception:

        app.logger.exception(
            "Prediction failed"
        )

        return jsonify({

            "error": "An internal prediction error occurred."

        }), 500


# --------------------------------------------------
# 7. DYNAMIC URL SCANNING API
# --------------------------------------------------

@app.route("/scan", methods=["POST"])
def scan():

    try:

        scan_start = time.perf_counter()

        data = request.get_json(silent=True)

        if not isinstance(data, dict):

            return jsonify({

                "success": False,

                "error": "Please provide a JSON object."

            }), 400

        raw_url = data.get("url")

        if not isinstance(raw_url, str):

            return jsonify({

                "success": False,

                "error": "Please provide a valid URL."

            }), 400

        if not raw_url.strip() or len(raw_url) > 4096:

            return jsonify({

                "success": False,

                "error": "Invalid URL length."

            }), 400

        # ------------------------------------------
        # 8. DYNAMIC URL NORMALIZATION AND VALIDATION
        # ------------------------------------------

        try:

            url = normalize_url(raw_url)

        except (ValueError, TypeError, OverflowError):

            return jsonify({

                "success": False,

                "error": "Invalid website URL."

            }), 400

        # ------------------------------------------
        # 9. AUTOMATIC FEATURE EXTRACTION
        # ------------------------------------------

        extraction_start = time.perf_counter()

        extraction_result = extract_with_timeout(
            url
        )

        extraction_time = (
            time.perf_counter() - extraction_start
        )

        # ------------------------------------------
        # 10. STRICT EXTRACTION RESPONSE VALIDATION
        # ------------------------------------------

        try:

            extraction_result = (
                validate_extraction_response(
                    extraction_result
                )
            )

        except (ValueError, TypeError, OverflowError):

            return jsonify({

                "success": False,

                "error": "Invalid extraction response."

            }), 502

        if extraction_result["success"] is False:

            error = extraction_result["error"]

            if error == "Feature extraction timed out.":

                return jsonify({

                    "success": False,

                    "error": "Feature extraction timed out."

                }), 504

            return jsonify({

                "success": False,

                "error": "Unable to extract website features."

            }), 502

        # ------------------------------------------
        # 11. STRICT FEATURE VALIDATION
        # ------------------------------------------

        features = extraction_result["features"]

        try:

            input_data = prepare_model_input(
                features
            )

        except (ValueError, TypeError, OverflowError):

            return jsonify({

                "success": False,

                "error": "Extracted features failed validation."

            }), 502

        # ------------------------------------------
        # 12. MODEL PREDICTION
        # ------------------------------------------

        prediction_start = time.perf_counter()

        prediction_result = generate_prediction(
            input_data
        )

        prediction_time = (
            time.perf_counter() - prediction_start
        )

        total_time = (
            time.perf_counter() - scan_start
        )

        # ------------------------------------------
        # 13. RETURN FINAL SCAN RESULT
        # ------------------------------------------

        return jsonify({

            "success": True,

            "url": url,

            "features_extracted": len(features),

            "prediction": prediction_result[
                "prediction"
            ],

            "result": prediction_result[
                "result"
            ],

            "legitimate_probability": prediction_result[
                "legitimate_probability"
            ],

            "phishing_probability": prediction_result[
                "phishing_probability"
            ],

            "extraction_time": round(
                extraction_time, 2
            ),

            "prediction_time": round(
                prediction_time, 4
            ),

            "total_time": round(
                total_time, 2
            ),

            "mode": "Dynamic local scanning",

            "notice": (
                "Model predictions do not guarantee "
                "website safety."
            )

        }), 200

    except RequestEntityTooLarge:

        raise

    except Exception:

        app.logger.exception(
            "Website scanning failed"
        )

        return jsonify({

            "success": False,

            "error": "An internal scanning error occurred."

        }), 500


# --------------------------------------------------
# 14. REQUEST SIZE ERROR HANDLING
# --------------------------------------------------

@app.errorhandler(413)
def request_too_large(error):

    return jsonify({

        "success": False,

        "error": "Request size limit exceeded."

    }), 413


# --------------------------------------------------
# 15. START FLASK SERVER
# --------------------------------------------------

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )