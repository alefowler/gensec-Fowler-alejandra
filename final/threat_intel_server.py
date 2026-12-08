"""
Threat Intelligence MCP Server.

Exposes three defensive threat-intelligence tools that an LLM agent can
orchestrate to produce a verdict on whether an IP address or URL/domain is
malicious:

  - check_ip_abuseipdb : queries AbuseIPDB for abuse reports on an IP
  - check_url_urlhaus  : queries abuse.ch URLhaus for known-malware URLs/hosts
  - geolocate_ip       : queries ip-api.com for geolocation, ISP and ASN of an IP

Secrets are read from the environment and never appear in the source:

  - ABUSEIPDB_API_KEY : AbuseIPDB API key (https://www.abuseipdb.com/account/api)
  - URLHAUS_AUTH_KEY  : abuse.ch Auth-Key (https://auth.abuse.ch/), which the
                        URLhaus API requires on every request

ip-api.com is a keyless public service.
"""

import ipaddress
import os

import requests
from fastmcp import FastMCP

mcp = FastMCP("ThreatIntel")

TIMEOUT = 15


def _valid_ip(ip: str) -> str | None:
    """Return the normalised IP address, or None if `ip` is not a valid one."""
    try:
        return str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        return None


@mcp.tool
def check_ip_abuseipdb(ip: str) -> dict:
    """
    Check an IPv4 or IPv6 address against the AbuseIPDB reputation database.

    Returns a summary of how often the address has been reported for abusive
    activity, including its abuse-confidence score (0-100, higher is worse),
    the total number of reports, the country, the ISP, and the usage type.
    Use this to judge whether an IP address is known to be malicious.

    Example usage:
    check_ip_abuseipdb("118.25.6.39")
    """
    api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if not api_key:
        return {"error": "AbuseIPDB API key is missing. Set the "
                         "ABUSEIPDB_API_KEY environment variable and restart "
                         "the server. No lookup was performed."}
    addr = _valid_ip(ip)
    if addr is None:
        return {"error": f"'{ip}' is not a valid IPv4 or IPv6 address."}

    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": addr, "maxAgeInDays": 90},
            timeout=TIMEOUT,
        )
    except requests.Timeout:
        return {"error": f"AbuseIPDB did not respond within {TIMEOUT} seconds "
                         f"while checking {addr}. Try again later."}
    except requests.ConnectionError:
        return {"error": f"Could not connect to AbuseIPDB to check {addr}. "
                         "Check the network connection."}
    except requests.RequestException as e:
        # Only the exception type is reported, so request details never leak.
        return {"error": f"AbuseIPDB request for {addr} failed "
                         f"({type(e).__name__})."}

    if not resp.ok:
        reasons = {
            401: "the API key was rejected; check ABUSEIPDB_API_KEY",
            402: "the account's plan does not allow this request",
            403: "the API key is not permitted to use this endpoint",
            422: "AbuseIPDB could not process this IP address",
            429: "the daily rate limit for this API key has been reached",
        }
        reason = reasons.get(resp.status_code)
        if reason is None:
            reason = ("AbuseIPDB is having server problems"
                      if resp.status_code >= 500 else "unexpected response")
        result = {
            "error": f"AbuseIPDB lookup failed for {addr}: {reason} "
                     f"(HTTP {resp.status_code}).",
            "status_code": resp.status_code,
        }
        # AbuseIPDB explains failures as {"errors": [{"detail": "..."}]}.
        try:
            errors = resp.json().get("errors")
            if isinstance(errors, list):
                details = [str(e["detail"]) for e in errors
                           if isinstance(e, dict) and e.get("detail")]
                if details:
                    result["detail"] = "; ".join(details)
        except (ValueError, AttributeError):
            pass
        if resp.status_code == 429 and resp.headers.get("Retry-After"):
            result["retry_after_seconds"] = resp.headers["Retry-After"]
        return result

    try:
        data = resp.json()["data"]
        if not isinstance(data, dict):
            raise TypeError
    except (ValueError, KeyError, TypeError):
        return {"error": f"AbuseIPDB returned an unreadable response for {addr}."}
    return {
        "ipAddress": data.get("ipAddress"),
        "abuseConfidenceScore": data.get("abuseConfidenceScore"),
        "totalReports": data.get("totalReports"),
        "numDistinctUsers": data.get("numDistinctUsers"),
        "countryCode": data.get("countryCode"),
        "isp": data.get("isp"),
        "usageType": data.get("usageType"),
        "domain": data.get("domain"),
        "isWhitelisted": data.get("isWhitelisted"),
        "lastReportedAt": data.get("lastReportedAt"),
    }


@mcp.tool
def check_url_urlhaus(url: str) -> dict:
    """
    Check a URL against abuse.ch URLhaus, a database of URLs used to
    distribute malware.

    Returns whether the URL is known to URLhaus, its threat classification,
    whether it is currently online, and any associated malware tags.
    A bare domain or IP (no scheme, e.g. "example.com") is looked up as a
    host instead, returning how many malware URLs URLhaus has seen on it.
    Use this to judge whether a URL or domain is a known malware host.

    Example usage:
    check_url_urlhaus("http://example.com/badfile.exe")
    """
    auth_key = os.getenv("URLHAUS_AUTH_KEY")
    if not auth_key:
        return {"error": "URLHAUS_AUTH_KEY environment variable is not set."}
    url = url.strip()
    is_url = "://" in url
    endpoint, payload = ("url", {"url": url}) if is_url else ("host", {"host": url})
    try:
        resp = requests.post(
            f"https://urlhaus-api.abuse.ch/v1/{endpoint}/",
            headers={"Auth-Key": auth_key},
            data=payload,
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        data = resp.json()
    except (requests.RequestException, ValueError) as e:
        return {"error": f"URLhaus lookup failed for {url}: {e}"}

    status = data.get("query_status")
    if status == "no_results":
        return {"query": url, "listed": False,
                "note": "Not found in URLhaus (no known malware record)."}
    if status != "ok":
        return {"error": f"URLhaus rejected the query for {url}: {status}"}

    if is_url:
        return {
            "query": url,
            "listed": True,
            "threat": data.get("threat"),
            "url_status": data.get("url_status"),
            "date_added": data.get("date_added"),
            "tags": data.get("tags"),
            "blacklists": data.get("blacklists"),
            "reporter": data.get("reporter"),
        }
    urls = data.get("urls") or []
    return {
        "query": url,
        "listed": True,
        "url_count": data.get("url_count"),
        "urls_online": sum(1 for u in urls if u.get("url_status") == "online"),
        "firstseen": data.get("firstseen"),
        "blacklists": data.get("blacklists"),
        "tags": sorted({t for u in urls for t in (u.get("tags") or [])}),
        "sample_urls": [u.get("url") for u in urls[:5]],
    }


@mcp.tool
def geolocate_ip(ip: str) -> dict:
    """
    Geolocate an IP address using the ip-api.com service.

    Returns the country, region, city, latitude/longitude, ISP,
    organization, and ASN for the address. Use this to add context about
    where an IP is hosted and which network operator owns it.

    Example usage:
    geolocate_ip("8.8.8.8")
    """
    # Validating first keeps arbitrary text out of the request path.
    addr = _valid_ip(ip)
    if addr is None:
        return {"error": f"'{ip}' is not a valid IPv4 or IPv6 address."}
    try:
        # ip-api.com's free tier is served over plain HTTP only.
        resp = requests.get(
            f"http://ip-api.com/json/{addr}",
            params={"fields": "status,message,country,countryCode,regionName,"
                              "city,lat,lon,isp,org,as,query"},
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        data = resp.json()
    except (requests.RequestException, ValueError) as e:
        return {"error": f"ip-api.com lookup failed for {addr}: {e}"}
    if data.get("status") != "success":
        return {"error": f"ip-api.com could not geolocate {addr}: "
                         f"{data.get('message', 'unknown error')}"}
    return {
        "ip": data.get("query"),
        "country": data.get("country"),
        "countryCode": data.get("countryCode"),
        "region": data.get("regionName"),
        "city": data.get("city"),
        "lat": data.get("lat"),
        "lon": data.get("lon"),
        "isp": data.get("isp"),
        "org": data.get("org"),
        "asn": data.get("as"),
    }


if __name__ == "__main__":
    mcp.run(transport="stdio")
