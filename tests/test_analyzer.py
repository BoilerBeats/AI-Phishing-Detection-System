
from src.analyzer import analyze_email


def test_legitimate_email():
    result = analyze_email(
        "Hello, our team meeting is scheduled for Monday."
    )
    assert result["risk_score"] == 0
    assert result["risk_level"] == "Low"


def test_urgency_detection():
    result = analyze_email("Please respond immediately.")
    assert result["risk_score"] == 20
    assert "Urgency or pressure" in result["indicators"]


def test_medium_risk():
    result = analyze_email("Please verify your account.")
    assert result["risk_score"] == 30
    assert result["risk_level"] == "Medium"


def test_high_risk():
    result = analyze_email(
        "URGENT: Account suspended. "
        "Verify your account immediately. "
        "Visit http://verification.example"
    )
    assert result["risk_score"] == 90
    assert result["risk_level"] == "High"


def test_maximum_score():
    result = analyze_email(
        "URGENT: Account suspended. "
        "Verify your account immediately. "
        "Payment required. "
        "Visit http://verification.example"
    )
    assert result["risk_score"] == 100


def test_empty_email():
    result = analyze_email("")
    assert result["risk_score"] == 0
    assert result["indicators"] == []


def test_case_insensitivity():
    result = analyze_email("URGENT")
    assert result["risk_score"] == 20


def test_duplicate_indicators():
    result = analyze_email("Urgent! Urgent! Urgent!")
    assert result["risk_score"] == 20

