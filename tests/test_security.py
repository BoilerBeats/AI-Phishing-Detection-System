
from src.security import get_domain, analyze_sender, analyze_urls


def test_domain_extraction():
    assert get_domain("support@example.com") == "example.com"


def test_display_name():
    assert get_domain(
        "Customer Support <support@example.com>"
    ) == "example.com"


def test_subdomain_extraction():
    assert get_domain(
        "support@mail.example.com"
    ) == "example.com"


def test_invalid_sender():
    result = analyze_sender("invalid-address")
    assert "Missing or invalid sender address" in result["indicators"]


def test_sender_mismatch():
    result = analyze_sender(
        "support@example.com",
        "support@example.org"
    )
    assert "Sender and reply-to domain mismatch" in result["indicators"]


def test_matching_sender():
    result = analyze_sender(
        "support@example.com",
        "help@example.com"
    )
    assert result["indicators"] == []


def test_http_url():
    result = analyze_urls("http://example.com")
    assert "Unencrypted HTTP connection" in result[0]["indicators"]


def test_ip_address_url():
    result = analyze_urls("https://192.0.2.10")
    assert "IP address used instead of domain" in result[0]["indicators"]


def test_embedded_user_information():
    result = analyze_urls("https://user@example.com")
    assert "URL contains embedded user information" in result[0]["indicators"]


def test_excessive_subdomains():
    result = analyze_urls("https://a.b.c.d.example.com")
    assert "Excessive subdomains" in result[0]["indicators"]


def test_punycode_domain():
    result = analyze_urls("https://xn--bcher-kva.example")
    assert "Punycode domain detected" in result[0]["indicators"]


def test_long_url():
    result = analyze_urls("https://example.com/" + "a" * 160)
    assert "Unusually long URL" in result[0]["indicators"]


def test_normal_https_url():
    result = analyze_urls("https://www.example.com")
    assert result[0]["indicators"] == []


def test_no_urls():
    assert analyze_urls("Hello, see you Monday.") == []


def test_duplicate_urls():
    result = analyze_urls(
        "https://example.com https://example.com"
    )
    assert len(result) == 1

