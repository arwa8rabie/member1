# -------------------------------------------------
# Task 4 – Central Risk Scoring Engine (N4)
# -------------------------------------------------
import json
from urllib.parse import urlparse

from n1_dns_network import n1_analyze
from n2_geolocation import analyze_geolocation
from n3_blacklist_checker import run_blacklist_scan


# -------------------------
# Extract domain from URL
# -------------------------
def extract_domain(url):
    """
    Converts full URL (https://example.com/path) → example.com
    If user enters raw domain (example.com), returns as-is.
    """
    parsed = urlparse(url)
    return parsed.hostname or url


# -------------------------
# Risk Level Classification
# -------------------------
def classify_risk(score):
    if score >= 70:
        return "HIGH"
    elif score >= 40:
        return "MEDIUM"
    return "LOW"


# -------------------------
# Central Risk Score
# -------------------------
def calculate_risk_score(n1_result, n2_result, n3_result):
    """Calculate central risk score (0–100) based on N1 + N2 + N3 indicators."""

    score = 0

    # -----------------------------
    # N1 Indicators (Whois / DNS)
    # -----------------------------
    if n1_result.get("recent_domain"):
        score += 15

    if n1_result.get("dynamic_dns_detected"):
        score += 10

    if n1_result.get("ttl_analysis", {}).get("is_suspicious_ttl"):
        score += 10

    # New N1 signals
    if n1_result.get("has_mx_record") is False:
        score += 5

    # -----------------------------
    # N2 Indicators (Geo / Hosting)
    # -----------------------------
    if n2_result.get("analysis_status") == "failed":
        score += 10  # unreachable or suspicious hosting

    if n2_result.get("risky_hosting_country"):
        score += 15

    if n2_result.get("is_suspicious_hosting"):
        score += 15

    # Ports only if NOT CDN
    if not n2_result.get("is_cdn"):
        unusual_ports = n2_result.get("unusual_open_ports", [])
        if unusual_ports:
            score += min(len(unusual_ports) * 2, 10)

    # -----------------------------
    # N3 Indicators (Blacklists)
    # -----------------------------
    vt = n3_result.get("virustotal", {})
    if vt.get("malicious"):
        score += 20
    elif vt.get("suspicious"):
        score += 10

    if n3_result.get("google_safe_browsing", {}).get("malicious"):
        score += 20

    pulse_count = n3_result.get("otx", {}).get("pulse_count", 0)
    if pulse_count > 20:
        score += 10
    elif pulse_count > 5:
        score += 5

    return min(score, 100)


# -------------------------
# Main Orchestration
# -------------------------
def run_full_analysis(url):
    """Run all scanners and return structured report"""

    clean_domain = extract_domain(url)

    # Run N1 (domain-based)
    n1_result = n1_analyze(clean_domain)

    # Run N2 (IP, country, hosting)
    n2_result = analyze_geolocation(clean_domain)

    # Run N3 (blacklists)
    n3_result = run_blacklist_scan(url)

    # Central Risk Score
    final_score = calculate_risk_score(n1_result, n2_result, n3_result)
    risk_level = classify_risk(final_score)

    return {
        "url": url,
        "domain_extracted": clean_domain,
        "risk_score": final_score,
        "risk_level": risk_level,
        "n1_module": n1_result,
        "n2_module": n2_result,
        "n3_module": n3_result
    }


# -------------------------
# Main Entry
# -------------------------
if __name__ == "__main__":
    print("=== N4 - Central Risk Scoring Engine ===")
    url = input("Enter FULL URL (including http/https): ").strip()

    result = run_full_analysis(url)

    print("\n=== Final Report ===")
    print(json.dumps(result, indent=2, ensure_ascii=False))
