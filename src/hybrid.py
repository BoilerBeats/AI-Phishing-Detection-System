import re
import json

from src.engine import assess_email
from src.predict import predict_email


def detect_bec(email_text):
    """Identify potential gift card fraud."""
    text = email_text.lower()
    indicators = []

    gift_cards = re.search(
        r"\bgift\s*cards?\b", text
    )

    code_request = re.search(
        r"\b(send|share|provide|forward)\b"
        r".{0,80}\b(codes?|pins?)\b",
        text,
        re.DOTALL
    )

    if gift_cards and code_request:
        indicators.append(
            "Potential BEC: gift card code request"
        )

    return indicators


def assess_hybrid(email_text, sender="", reply_to=""):
    """Combine machine learning and security rules."""

    ml_result = predict_email(email_text)

    rule_result = assess_email(
        email_text=email_text,
        sender=sender,
        reply_to=reply_to
    )

    ml_score = round(
        ml_result["phishing_probability"] * 100, 2
    )

    rule_score = rule_result["risk_score"]
    bec_indicators = detect_bec(email_text)

    indicators = list(rule_result["indicators"])
    indicators.extend(bec_indicators)

    hybrid_score = max(ml_score, rule_score)

    # Escalate potential gift card fraud
    if bec_indicators:
        hybrid_score = max(hybrid_score, 75)

    hybrid_score = min(hybrid_score, 100)

    strong_evidence = (
        rule_score >= 60
        or ml_score >= 80
        or (bool(bec_indicators) and rule_score >= 20)
    )

    if strong_evidence:
        risk_level = "High"
        recommendation = (
            "Do not click links or disclose information. "
            "Report the email to your security team."
        )
    elif hybrid_score >= 30:
        risk_level = "Medium"
        recommendation = (
            "Verify the sender independently "
            "before responding."
        )
    else:
        risk_level = "Low"
        recommendation = (
            "Continue exercising normal "
            "security precautions."
        )

    return {
        "hybrid_risk_score": hybrid_score,
        "risk_level": risk_level,
        "machine_learning": ml_result,
        "ml_risk_score": ml_score,
        "rule_risk_score": rule_score,
        "indicators": list(dict.fromkeys(indicators)),
        "sender_analysis": rule_result["sender_analysis"],
        "url_analysis": rule_result["url_analysis"],
        "recommendation": recommendation
    }


if __name__ == "__main__":
    email = (
        "I am in a meeting and cannot talk. "
        "Please purchase five gift cards and "
        "send me the codes as soon as possible."
    )

    report = assess_hybrid(
        email_text=email,
        sender="manager@example.com",
        reply_to="manager@example.com"
    )

    print("\n=== HYBRID PHISHING DETECTION ===")
    print(json.dumps(report, indent=4))
