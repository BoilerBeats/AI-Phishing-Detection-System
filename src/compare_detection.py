from src.hybrid import assess_hybrid


def run_comparison():
    examples = [
        (
            "Routine business email",
            "Hi team, the quarterly meeting is "
            "scheduled for Thursday at 9 AM.",
            False
        ),
        (
            "Credential phishing",
            "Your mailbox will be disabled. "
            "Verify your password immediately at "
            "https://account-check.example/login",
            True
        ),
        (
            "Financial phishing",
            "You have won a cash prize. Provide "
            "your bank account details to claim it.",
            True
        ),
        (
            "Gift card fraud",
            "Please buy three gift cards and "
            "send me the PINs immediately.",
            True
        ),
        (
            "Legitimate gift card discussion",
            "We are purchasing gift cards for "
            "our employee appreciation event.",
            False
        ),
        (
            "Security awareness training",
            "Never purchase gift cards and "
            "send the codes to unknown callers.",
            False
        ),
        (
            "Suspicious URL",
            "Review your account information at "
            "http://192.0.2.10/verify",
            True
        ),
        (
            "Personal email",
            "Thanks for dinner yesterday. "
            "It was great seeing everyone.",
            False
        )
    ]

    correct = {"rules": 0, "ml": 0, "hybrid": 0}

    for name, email, expected in examples:
        result = assess_hybrid(
            email_text=email,
            sender="sender@example.com",
            reply_to="sender@example.com"
        )

        rules = result["rule_risk_score"] >= 60
        ml = (
            result["machine_learning"]["classification"]
            == "Phishing Email"
        )
        hybrid = result["risk_level"] == "High"

        correct["rules"] += int(rules == expected)
        correct["ml"] += int(ml == expected)
        correct["hybrid"] += int(hybrid == expected)

        print(f"\n=== {name.upper()} ===")
        print(f"Expected threat: {expected}")
        print(f"Rule score: {result['rule_risk_score']}")
        print(f"ML score: {result['ml_risk_score']}")
        print(f"Hybrid score: {result['hybrid_risk_score']}")
        print(f"Hybrid risk: {result['risk_level']}")
        print(f"Indicators: {result['indicators']}")
        print(f"Correct: {hybrid == expected}")

    print("\n=== COMPARATIVE ACCURACY ===")

    for method, count in correct.items():
        accuracy = count / len(examples)
        print(
            f"{method.upper()}: "
            f"{count}/{len(examples)} "
            f"({accuracy:.2%})"
        )


if __name__ == "__main__":
    run_comparison()
