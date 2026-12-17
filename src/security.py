
import re
import ipaddress
from urllib.parse import urlparse
from email.utils import parseaddr

import tldextract


# Use the bundled domain suffix list without network requests.
extract_domain = tldextract.TLDExtract(suffix_list_urls=())


def get_domain(address):
    """Extract the registered domain from an email address."""
    _, email_address = parseaddr(address)

    if "@" not in email_address:
        return ""

    hostname = email_address.rsplit("@", 1)[1].lower()
    extracted = extract_domain(hostname)

    return extracted.top_domain_under_public_suffix or hostname


def analyze_sender(sender, reply_to=""):
    """Identify potential sender-related phishing indicators."""
    indicators = []

    sender_domain = get_domain(sender)
    reply_domain = get_domain(reply_to)

    if not sender_domain:
        indicators.append("Missing or invalid sender address")

    if sender_domain and reply_domain:
        if sender_domain != reply_domain:
            indicators.append("Sender and reply-to domain mismatch")

    return {
        "sender_domain": sender_domain,
        "reply_to_domain": reply_domain,
        "indicators": indicators
    }


def analyze_urls(email_text):
    """Inspect URLs without visiting external websites."""
    urls = re.findall(
        r'https?://[^\s<>"\']+',
        email_text,
        re.IGNORECASE
    )

    results = []

    for raw_url in dict.fromkeys(urls):
        url = raw_url.rstrip(".,;!?")
        indicators = []

        try:
            parsed = urlparse(url)
            hostname = parsed.hostname or ""

            if not hostname:
                indicators.append("Missing URL hostname")

            if parsed.scheme.lower() == "http":
                indicators.append("Unencrypted HTTP connection")

            try:
                ipaddress.ip_address(hostname)
                indicators.append("IP address used instead of domain")
            except ValueError:
                pass

            if parsed.username is not None:
                indicators.append("URL contains embedded user information")

            if len(hostname.split(".")) > 4:
                indicators.append("Excessive subdomains")

            if any(
                label.startswith("xn--")
                for label in hostname.split(".")
            ):
                indicators.append("Punycode domain detected")

            if len(url) > 150:
                indicators.append("Unusually long URL")

        except ValueError:
            hostname = ""
            indicators.append("Malformed URL")

        results.append({
            "url": url,
            "hostname": hostname,
            "indicators": indicators
        })

    return results


if __name__ == "__main__":
    sender_result = analyze_sender(
        "support@company.com",
        "verification@unrelated.example"
    )

    url_results = analyze_urls(
        "Visit http://192.0.2.10/verify "
        "or https://www.example.com"
    )

    print("\nSENDER ANALYSIS")
    print(sender_result)

    print("\nURL ANALYSIS")

    for result in url_results:
        print(result)

