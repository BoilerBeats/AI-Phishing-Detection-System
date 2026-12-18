from pathlib import Path
import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

ROOT = Path(__file__).resolve().parents[1]
DATA_PATH = ROOT / "data" / "cleaned_emails.csv"
MODEL_PATH = ROOT / "models" / "phishing_model.joblib"


def train_model():
    df = pd.read_csv(DATA_PATH)

    X = df["text"]
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y
    )

    print("\n=== TRAINING DATA ===")
    print(f"Training emails: {len(X_train):,}")
    print(f"Testing emails: {len(X_test):,}")

    model = Pipeline([
        ("tfidf", TfidfVectorizer(
            max_features=50000,
            ngram_range=(1, 2),
            sublinear_tf=True
        )),
        ("classifier", LogisticRegression(
            max_iter=1000,
            random_state=42,
            class_weight="balanced"
        ))
    ])

    print("\nTraining phishing detection model...")
    model.fit(X_train, y_train)

    predictions = model.predict(X_test)

    print("\n=== MODEL PERFORMANCE ===")
    print(f"Accuracy: {accuracy_score(y_test, predictions):.2%}")

    print("\n=== CLASSIFICATION REPORT ===")
    print(classification_report(
        y_test,
        predictions,
        labels=[0, 1],
        target_names=["Safe Email", "Phishing Email"]
    ))

    print("\n=== CONFUSION MATRIX ===")
    print(confusion_matrix(y_test, predictions, labels=[0, 1]))

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, MODEL_PATH)

    print(f"\nModel saved to: {MODEL_PATH}")


if __name__ == "__main__":
    train_model()
