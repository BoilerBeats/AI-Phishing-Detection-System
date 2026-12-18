import pytest
from src.hybrid import assess_hybrid


def analyze(text, sender="manager@example.com",
            reply_to="manager@example.com"):
    return assess_hybrid(
        email_text=text,
        sender=sender,
        reply_to=reply_to
    )


def test_legitimate_email():
    result = analyze(
        "Hi team, our weekly meeting is scheduled "
        "for Monday at 10 AM. Please review the "
        "attached agenda before the meeting."
    )
    assert result["risk_level"] == "Low"


def test_credential_phishing():
    result = analyze(
        "URGENT: Your account has been suspended. "
        "Verify your password immediately at "
        "http://192.0.2.10/verify or your account "
        "will be permanently closed.",
        sender="support@example.com",
        reply_to="verification@example.org"
    )
    assert result["risk_level"] == "High"


def test_gift_card_fraud():
    result = analyze(
        "I am in a meeting and cannot talk. "
        "Please purchase five gift cards and "
        "send me the codes as soon as possible."
    )
    assert result["risk_level"] in ("Medium", "High")
    assert any(
        "BEC" in indicator
        for indicator in result["indicators"]
    )


def test_report_structure():
    result = analyze("Hello, see you tomorrow.")

    required_keys = {
        "hybrid_risk_score",
        "risk_level",
        "machine_learning",
        "ml_risk_score",
        "rule_risk_score",
        "indicators",
        "sender_analysis",
        "url_analysis",
        "recommendation"
    }

    assert required_keys.issubset(result.keys())


def test_score_boundaries():
    result = analyze("Please review the meeting agenda.")

    for key in (
        "hybrid_risk_score",
        "ml_risk_score",
        "rule_risk_score"
    ):
        assert 0 <= result[key] <= 100


def test_ml_probability():
    result = analyze("Hello, see you tomorrow.")
    probability = result["machine_learning"][
        "phishing_probability"
    ]

    assert 0 <= probability <= 1
    assert result["ml_risk_score"] == pytest.approx(
        probability * 100, abs=0.01
    )


def test_unique_indicators():
    result = analyze(
        "URGENT URGENT URGENT. Verify your account "
        "immediately. http://192.0.2.10/verify"
    )

    indicators = result["indicators"]
    assert len(indicators) == len(set(indicators))


def test_recommendation_present():
    result = analyze("Please review the agenda.")
    assert result["recommendation"].strip()
