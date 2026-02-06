import os
import requests
import base64
from urllib.parse import urlparse
from dotenv import load_dotenv

# ---------------------------------
# Load environment variables
# ---------------------------------
load_dotenv()

VT_API_KEY = os.getenv("VT_API_KEY")
GSB_API_KEY = os.getenv("GSB_API_KEY")
OTX_API_KEY = os.getenv("OTX_API_KEY")

if not VT_API_KEY or not GSB_API_KEY or not OTX_API_KEY:
    raise RuntimeError(
        "API keys not set. Please check your .env file."
    )

# NOTE:
# External security APIs are rate-limited.
# Production systems should implement caching
# and request throttling to avoid quota exhaustion.

# ---------------------------------
# Extract domain from URL
# ---------------------------------
def extract_domain(url):
    parsed = urlparse(url)
    return parsed.hostname

# ---------------------------------
# VirusTotal URL Check
# ---------------------------------
def check_virustotal_url(url):
    try:
        encoded_url = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        vt_url = f"https://www.virustotal.com/api/v3/urls/{encoded_url}"
        headers = {"x-apikey": VT_API_KEY}

        resp = requests.get(vt_url, headers=headers, timeout=5).json()
        stats = resp.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})

        return {
            "malicious": stats.get("malicious", 0) > 0,
            "suspicious": stats.get("suspicious", 0) > 0
        }

    except Exception as e:
        return {
            "malicious": None,
            "error": str(e)
        }

# ---------------------------------
# Google Safe Browsing Check
# ---------------------------------
def check_google_safe_browsing(url):
    api_url = (
        "https://safebrowsing.googleapis.com/v4/"
        f"threatMatches:find?key={GSB_API_KEY}"
    )

    payload = {
        "client": {
            "clientId": "phishing-scanner",
            "clientVersion": "1.0"
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE"
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}]
        }
    }

    try:
        resp = requests.post(api_url, json=payload, timeout=5).json()
        return {
            "malicious": bool(resp.get("matches"))
        }

    except Exception as e:
        return {
            "malicious": None,
            "error": str(e)
        }

# ---------------------------------
# AlienVault OTX Domain Check
# ---------------------------------
def check_otx(domain):
    try:
        url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/general"
        headers = {"X-OTX-API-KEY": OTX_API_KEY}

        resp = requests.get(url, headers=headers, timeout=5).json()
        pulses = resp.get("pulse_info", {}).get("count", 0)

        return {
            "pulse_count": pulses
        }

    except Exception as e:
        return {
            "pulse_count": None,
            "error": str(e)
        }

# ---------------------------------
# Unified Blacklist Scan
# ---------------------------------
def run_blacklist_scan(url):
    domain = extract_domain(url)

    return {
        "input_url": url,
        "domain": domain,
        "virustotal": check_virustotal_url(url),
        "google_safe_browsing": check_google_safe_browsing(url),
        "otx": check_otx(domain)
    }

# ---------------------------------
# Main Entry (Testing)
# ---------------------------------
if __name__ == "__main__":
    import json

    url = input("Enter FULL URL (including http/https): ").strip()
    result = run_blacklist_scan(url)

    print(json.dumps(result, indent=2, ensure_ascii=False))
