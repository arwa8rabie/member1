import dns.resolver
import requests
import socket

RISKY_COUNTRIES = ["RU", "CN", "IR", "KP"]
UNUSUAL_PORTS = [21, 23, 8080, 8888, 2082, 2083, 2086, 2087, 2095, 2096]

KNOWN_CDNS = ["cloudflare", "akamai", "fastly", "cloudfront"]

# -----------------------------
# Resolve Domain to IP
# -----------------------------
def resolve_ip(domain):
    try:
        answers = dns.resolver.resolve(domain, "A")
        return answers[0].to_text()
    except:
        return None

# -----------------------------
# Geolocate IP
# -----------------------------
def geolocate_ip(ip):
    try:
        url = f"http://ip-api.com/json/{ip}"
        resp = requests.get(url, timeout=3).json()
        return resp
    except:
        return None

# -----------------------------
# Scan Unusual Ports
# -----------------------------
def scan_unusual_ports(ip):
    open_ports = []
    for port in UNUSUAL_PORTS:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.4)
        try:
            if sock.connect_ex((ip, port)) == 0:
                open_ports.append(port)
        except:
            pass
        finally:
            sock.close()
    return open_ports

# -----------------------------
# Main Analyzer
# -----------------------------
def analyze_geolocation(domain):
    ip = resolve_ip(domain)
    if not ip:
        return {
            "analysis_status": "failed",
            "error": "Could not resolve domain to IP."
        }

    geo = geolocate_ip(ip)
    if not geo:
        return {
            "analysis_status": "failed",
            "ip_address": ip,
            "error": "Geolocation lookup failed."
        }

    isp = geo.get("isp", "").lower()
    org = geo.get("org", "").lower()
    asn = geo.get("as", "")

    is_cdn = any(cdn in isp for cdn in KNOWN_CDNS)
    is_major_hosting = any(x in isp for x in ["google", "amazon", "microsoft", "cloudflare"])
    is_suspicious_hosting = not is_major_hosting and geo.get("countryCode") in RISKY_COUNTRIES

    unusual_ports = [] if is_cdn else scan_unusual_ports(ip)

    return {
        "analysis_status": "success",
        "ip_address": ip,
        "geolocation": geo,
        "hosting_provider": geo.get("isp"),
        "organization": geo.get("org"),
        "asn": asn,
        "risky_hosting_country": geo.get("countryCode") in RISKY_COUNTRIES,
        "is_cdn": is_cdn,
        "is_major_hosting": is_major_hosting,
        "is_suspicious_hosting": is_suspicious_hosting,
        "unusual_open_ports": unusual_ports
    }
