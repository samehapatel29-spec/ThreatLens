import os
import pandas as pd
import joblib

from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    accuracy_score,
    f1_score
)

from backend.feature_extraction import extract_features, FEATURE_NAMES
from backend.predict import MODEL_PATH, validate_model_version


# Dataset location
DATASET_PATH = Path("dataset/urls.csv")

# Environment variable providing the explicit artifact version
MODEL_VERSION_ENV_VAR = "THREATLENS_MODEL_VERSION"

# Expected dataset columns
URL_COLUMN = "url"
LABEL_COLUMN = "label"


def get_model_version() -> str:
    raw_version = os.getenv(MODEL_VERSION_ENV_VAR)
    if raw_version is None or not raw_version.strip():
        raise ValueError(
            f"Environment variable '{MODEL_VERSION_ENV_VAR}' must be set "
            "to a valid model version before training."
        )
    return validate_model_version(raw_version)


def train_model():

    model_version = get_model_version()

    print("Loading dataset...")

    if not DATASET_PATH.exists():
        raise FileNotFoundError(
            f"Dataset not found: {DATASET_PATH}"
        )

    data = pd.read_csv(DATASET_PATH)

    # Check required columns
    if URL_COLUMN not in data.columns or LABEL_COLUMN not in data.columns:
        raise ValueError(
            f"Dataset must contain '{URL_COLUMN}' and '{LABEL_COLUMN}' columns."
        )

    # Remove missing values and duplicate URLs
    data = data.dropna(subset=[URL_COLUMN, LABEL_COLUMN])
    data = data.drop_duplicates(subset=[URL_COLUMN])

    # Ensure labels are numeric: 0 = legitimate, 1 = phishing
    data[LABEL_COLUMN] = pd.to_numeric(
        data[LABEL_COLUMN], errors="coerce"
    )
    data = data.dropna(subset=[LABEL_COLUMN])

    if not set(data[LABEL_COLUMN].unique()).issubset({0, 1}):
        raise ValueError(
            "Labels must be 0 (legitimate) or 1 (phishing). "
            "Verify the dataset's label meanings first."
        )

    if data[LABEL_COLUMN].nunique() != 2:
        raise ValueError("Dataset must contain both label classes.")

    print(f"Total usable records: {len(data)}")
    print("\nClass distribution:")
    print(data[LABEL_COLUMN].value_counts())

    print("\nExtracting URL features...")

    X = pd.DataFrame(
        [
            extract_features(url)
            for url in data[URL_COLUMN].astype(str)
        ]
    )

    X = X[FEATURE_NAMES]
    y = data[LABEL_COLUMN].astype(int)

    # Split data into training and testing sets
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.2,
        random_state=42,
        stratify=y
    )

    print("\nTraining Random Forest model...")

    model = RandomForestClassifier(
        n_estimators=150,
        random_state=42,
        class_weight="balanced",
        n_jobs=-1
    )

    model.fit(X_train, y_train)

    # Evaluate model on unseen test data
    predictions = model.predict(X_test)

    print("\n--- MODEL EVALUATION ---")
    print("Accuracy:", accuracy_score(y_test, predictions))
    print("F1 Score:", f1_score(y_test, predictions))
    print("\nConfusion Matrix:")
    print(confusion_matrix(y_test, predictions))
    print("\nClassification Report:")
    print(classification_report(y_test, predictions))

    # Save trained model and feature order
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)

    joblib.dump(
        {
            "model": model,
            "feature_names": FEATURE_NAMES,
            "model_version": model_version,
        },
        MODEL_PATH
    )

    print("\nModel saved successfully!")


if __name__ == "__main__":
    train_model()