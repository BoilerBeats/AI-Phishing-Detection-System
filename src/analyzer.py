
import re


def analyze_email(email_text):
    """Analyze email text for potential phishing indicators."""

    indicators = []
    risk_score = 0

    phishing_patterns = {
        "Urgency or pressure": (
            r"\b(urgent|immediately|act now|expires today)\b",
            20
        ),
        "Credential request": (
            r"\b(verify your account|confirm your password|"
            r"login credentials|reset your password)\b",
            30
        ),
        "Financial solicitation": (
            r"\b(wire transfer|gift card|payment required|"
            r"bank account)\b",
            25
        ),
        "Threat or intimidation": (
            r"\b(account suspended|account terminated|"
            r"legal action|account locked)\b",
            25
        ),
        "Unencrypted HTTP link": (
            r"http://",
            15
        )
    }

    for indicator, (pattern, weight) in phishing_patterns.items():
        if re.search(pattern, email_text, re.IGNORECASE):
            indicators.append(indicator)
            risk_score += weight

    risk_score = min(risk_score, 100)

    if risk_score >= 60:
        risk_level = "High"
    elif risk_score >= 30:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "indicators": indicators
    }


if __name__ == "__main__":
    sample_email = """
    URGENT: Your account suspended notice.
    Verify your account immediately.
    Visit http://account-verification.example
    """

    result = analyze_email(sample_email)

    print("\nPHISHING DETECTION REPORT")
    print("-" * 35)
    print(f"Risk Score: {result['risk_score']}/100")
    print(f"Risk Level: {result['risk_level']}")
    print("\nDetected Indicators:")

    for indicator in result["indicators"]:
        print(f"- {indicator}")

