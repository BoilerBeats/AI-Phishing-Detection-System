from pathlib import Path
import joblib

MODEL_PATH = (
    Path(__file__).resolve().parents[1]
    / "models"
    / "phishing_model.joblib"
)

model = joblib.load(MODEL_PATH)


def predict_email(text):
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Email text cannot be empty.")

    prediction = int(model.predict([text])[0])
    probabilities = model.predict_proba([text])[0]

    phishing_index = list(model.classes_).index(1)

    return {
        "classification": (
            "Phishing Email" if prediction == 1
            else "Safe Email"
        ),
        "confidence": float(max(probabilities)),
        "phishing_probability": float(
            probabilities[phishing_index]
        )
    }


if __name__ == "__main__":
    examples = [
        (
            "Legitimate email",
            "Hi team, our weekly meeting is scheduled "
            "for Monday at 10 AM. Please review the "
            "attached agenda before the meeting."
        ),
        (
            "Credential phishing",
            "URGENT: Your account has been suspended. "
            "Verify your password immediately at "
            "https://verify-account.example/login "
            "or your account will be permanently closed."
        ),
        (
            "Financial phishing",
            "Congratulations! You have won $50,000. "
            "Send your banking details immediately "
            "to claim your prize."
        ),
        (
            "Normal personal email",
            "Hey, are we still getting together "
            "for dinner on Saturday?"
        ),
        (
            "Business email compromise",
            "I am in a meeting and cannot talk. "
            "Please purchase five gift cards and "
            "send me the codes as soon as possible."
        )
    ]

    for name, email in examples:
        result = predict_email(email)

        print(f"\n=== {name.upper()} ===")
        print(f"Result: {result['classification']}")
        print(f"Confidence: {result['confidence']:.2%}")
        print(
            "Phishing probability: "
            f"{result['phishing_probability']:.2%}"
        )
