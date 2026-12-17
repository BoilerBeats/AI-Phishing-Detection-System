
import json

from src.analyzer import analyze_email
from src.security import analyze_sender, analyze_urls


SECURITY_WEIGHTS = {
    "Missing or invalid sender address": 15,
    "Sender and reply-to domain mismatch": 25,
    "Missing URL hostname": 15,
    "Unencrypted HTTP connection": 15,
    "IP address used instead of domain": 25,
    "URL contains embedded user information": 25,
    "Excessive subdomains": 10,
    "Punycode domain detected": 15,
    "Unusually long URL": 10,
    "Malformed URL": 20
}


def assess_email(email_text, sender="", reply_to=""):
    """Combine language, sender, and URL risk analysis."""

    text_result = analyze_email(email_text)
    sender_result = analyze_sender(sender, reply_to)
    url_results = analyze_urls(email_text)

    risk_score = text_result["risk_score"]
    indicators = list(text_result["indicators"])

    security_indicators = list(sender_result["indicators"])

    for url_result in url_results:
        security_indicators.extend(url_result["indicators"])

    # Count each security indicator only once.
    for indicator in dict.fromkeys(security_indicators):

        # Prevent double-counting HTTP indicators.
        if (
            indicator == "Unencrypted HTTP connection"
            and "Unencrypted HTTP link" in indicators
        ):
            continue

        if indicator not in indicators:
            indicators.append(indicator)
            risk_score += SECURITY_WEIGHTS.get(indicator, 0)

    risk_score = min(risk_score, 100)

    if risk_score >= 60:
        risk_level = "High"
        recommendation = (
            "Do not click links or open attachments. "
            "Report the email to your security team."
        )
    elif risk_score >= 30:
        risk_level = "Medium"
        recommendation = (
            "Verify the sender independently before responding."
        )
    else:
        risk_level = "Low"
        recommendation = (
            "No major warning signs detected. "
            "Continue exercising normal security precautions."
        )

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "indicators": indicators,
        "sender_analysis": sender_result,
        "url_analysis": url_results,
        "recommendation": recommendation
    }


if __name__ == "__main__":
    sample_email = """
    Urgent: Verify your account immediately.
    Visit http://192.0.2.10/verify
    """

    report = assess_email(
        email_text=sample_email,
        sender="support@example.com",
        reply_to="verification@example.org"
    )

    print("\nUNIFIED PHISHING DETECTION REPORT")
    print("-" * 40)
    print(json.dumps(report, indent=4))

