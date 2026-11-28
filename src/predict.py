from pathlib import Path

import joblib
import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_PATH = PROJECT_ROOT / "data" / "KDDTrain+Multi.csv"
MODEL_PATH = PROJECT_ROOT / "models" / "threat_detector_rf.pkl"
TARGET_CANDIDATES = ["class", "xAttack", "label"]

if not MODEL_PATH.exists():
    raise FileNotFoundError(
        f"Trained model not found at {MODEL_PATH}. Run src/train.py first."
    )

if not DATA_PATH.exists():
    raise FileNotFoundError(
        f"Test data not found at {DATA_PATH}. Run src/preprocess.py first."
    )

# Load model
model = joblib.load(MODEL_PATH)

# Load test data (or any new data)
df = pd.read_csv(DATA_PATH)

target_column = next((column for column in TARGET_CANDIDATES if column in df.columns), None)

if target_column is None:
    raise ValueError(
        f"Expected one of {TARGET_CANDIDATES} as the target column in the dataset."
    )

# Separate features
X = df.drop(target_column, axis=1)

# Make prediction
predictions = model.predict(X)
confidences = model.predict_proba(X).max(axis=1)

# Preview predictions
for i in range(min(5, len(predictions))):
    print(f"Prediction: {predictions[i]}, Confidence: {confidences[i]:.2f}")
