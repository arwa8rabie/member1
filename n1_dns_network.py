import whois as pythonwhois
import dns.resolver
import tldextract
from datetime import datetime, timezone
from dateutil import parser as dateparser

# Known Dynamic DNS Providers
DYNAMIC_DNS_PROVIDERS = [
    "duckdns", "no-ip", "dynu", "afraid", "dyndns",
    "hopto", "zapto", "changeip", "myftp"
]

# -----------------------------
# WHOIS Lookup
# -----------------------------
def get_whois(domain):
    try:
        data = pythonwhois.whois(domain)
        return data
    except:
        return {}

# -----------------------------
# DNS Records (A, MX, NS)
# -----------------------------
def get_dns_records(domain):
    resolver = dns.resolver.Resolver()
    results = {}
    for rtype in ["A", "MX", "NS"]:
        try:
            answers = resolver.resolve(domain, rtype, raise_on_no_answer=False)
            results[rtype] = [
                {"value": record.to_text(), "ttl": answers.rrset.ttl}
                for record in answers
            ] if answers else []
        except:
            results[rtype] = []
    return results

# -----------------------------
# Domain Age Calculation
# -----------------------------
def get_domain_age(whois_data):
    creation_date = whois_data.get("creation_date")
    if not creation_date:
        return None

    if isinstance(creation_date, list):
        creation_date = creation_date[0]

    try:
        if isinstance(creation_date, str):
            creation_date = dateparser.parse(creation_date)

        now = datetime.now(timezone.utc)

        if creation_date.tzinfo is None:
            creation_date = creation_date.replace(tzinfo=timezone.utc)

        return (now - creation_date).days
    except:
        return None

# -----------------------------
# Detect Dynamic DNS
# -----------------------------
def detect_dynamic_dns(domain):
    extracted = tldextract.extract(domain)
    sub = extracted.subdomain.lower()
    dom = extracted.domain.lower()

    for provider in DYNAMIC_DNS_PROVIDERS:
        if provider in sub or provider in dom:
            return True
    return False

# -----------------------------
# TTL Analysis (Age-aware)
# -----------------------------
def analyze_ttl(dns_records, domain_age_days):
    ttls = [record["ttl"] for rtype in dns_records for record in dns_records[rtype]]

    if not ttls:
        return {
            "min_ttl": None,
            "max_ttl": None,
            "is_suspicious_ttl": False
        }

    min_ttl = min(ttls)
    max_ttl = max(ttls)

    # TTL considered suspicious ONLY if domain is new
    suspicious = (
        domain_age_days is not None
        and domain_age_days < 90
        and min_ttl < 300
    )

    return {
        "min_ttl": min_ttl,
        "max_ttl": max_ttl,
        "is_suspicious_ttl": suspicious
    }

# -----------------------------
# Main Analyzer
# -----------------------------
def n1_analyze(domain):
    who = get_whois(domain)
    dns_records = get_dns_records(domain)

    age_days = get_domain_age(who)
    dynamic_dns = detect_dynamic_dns(domain)

    ttl_info = analyze_ttl(dns_records, age_days)

    has_mx = len(dns_records.get("MX", [])) > 0

    registrar = who.get("registrar")

    return {
        "domain_age_days": age_days,
        "recent_domain": age_days is not None and age_days < 30,
        "dynamic_dns_detected": dynamic_dns,
        "has_mx_record": has_mx,
        "registrar": registrar,
        "ttl_analysis": ttl_info
    }
