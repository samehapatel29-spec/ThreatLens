import joblib
import pandas as pd

from pathlib import Path
from backend.feature_extraction import extract_features


MODEL_PATH = Path("models/phishing_model.joblib")


def predict_url(url):

    if not url or not url.strip():
        raise ValueError("Please provide a valid URL.")

    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            "Trained model not found. Train the model first."
        )

    # Load trained model
    saved_data = joblib.load(MODEL_PATH)

    model = saved_data["model"]
    feature_names = saved_data["feature_names"]

    # Extract features from submitted URL
    features = extract_features(url)

    # Convert features into a DataFrame
    input_data = pd.DataFrame(
        [features],
        columns=feature_names
    )

    # Predict URL category
    prediction = int(model.predict(input_data)[0])

    # Get model probability
    probabilities = model.predict_proba(input_data)[0]
    phishing_probability = float(probabilities[
        list(model.classes_).index(1)
    ])

    if prediction == 1:
        result = "Phishing"
    else:
        result = "No threat detected"

    return {
        "url": url,
        "prediction": prediction,
        "result": result,
        "phishing_probability": round(
            phishing_probability, 4
        )
    }