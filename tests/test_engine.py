
from src.engine import assess_email


def test_legitimate_email():
    result = assess_email(
        "Our meeting is scheduled for Monday.",
        sender="employee@example.com"
    )
    assert result["risk_score"] == 0
    assert result["risk_level"] == "Low"


def test_high_risk_email():
    result = assess_email(
        "Urgent: Verify your account immediately. "
        "Visit http://192.0.2.10/verify",
        sender="support@example.com",
        reply_to="verification@example.org"
    )
    assert result["risk_score"] == 100
    assert result["risk_level"] == "High"


def test_http_not_double_counted():
    result = assess_email(
        "Visit http://example.com",
        sender="employee@example.com"
    )
    assert result["risk_score"] == 15


def test_sender_mismatch_score():
    result = assess_email(
        "Hello",
        sender="support@example.com",
        reply_to="support@example.org"
    )
    assert result["risk_score"] == 25


def test_missing_sender():
    result = assess_email("Hello")
    assert result["risk_score"] == 15


def test_medium_risk_recommendation():
    result = assess_email(
        "Verify your account.",
        sender="support@example.com"
    )
    assert result["risk_level"] == "Medium"
    assert "Verify the sender" in result["recommendation"]


def test_repeated_url_indicators():
    result = assess_email(
        "https://192.0.2.10 https://192.0.2.20",
        sender="support@example.com"
    )
    assert result["risk_score"] == 25


def test_report_structure():
    result = assess_email(
        "Hello",
        sender="employee@example.com"
    )

    expected_keys = {
        "risk_score",
        "risk_level",
        "indicators",
        "sender_analysis",
        "url_analysis",
        "recommendation"
    }

    assert set(result.keys()) == expected_keys

