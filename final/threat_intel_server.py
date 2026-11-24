"""
Threat Intelligence MCP Server.

Exposes three defensive threat-intelligence tools that an LLM agent can
orchestrate to produce a verdict on whether an IP address or URL/domain is
malicious:

  - check_ip_abuseipdb : queries AbuseIPDB for abuse reports on an IP
  - check_url_urlhaus  : queries abuse.ch URLhaus for known-malware URLs/hosts
  - geolocate_ip       : queries ip-api.com for geolocation, ISP and ASN of an IP

Only AbuseIPDB requires an API key, read from the ABUSEIPDB_API_KEY
environment variable so that no secret appears in the source. URLhaus and
ip-api.com are keyless public services.
"""

import os
import requests
from fastmcp import FastMCP, Context

mcp = FastMCP("ThreatIntel")

ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")


@mcp.tool("check_ip_abuseipdb")
async def check_ip_abuseipdb(ip: str, ctx: Context = None):
    """
    Check an IPv4 or IPv6 address against the AbuseIPDB reputation database.

    Returns a summary of how often the address has been reported for abusive
    activity, including its abuse-confidence score (0-100, higher is worse),
    the total number of reports, the country, the ISP, and the usage type.
    Use this to judge whether an IP address is known to be malicious.

    Example usage:
    check_ip_abuseipdb("118.25.6.39")
    """
    if not ABUSEIPDB_API_KEY:
        return "Error: ABUSEIPDB_API_KEY environment variable is not set."
    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=15,
        )
        resp.raise_for_status()
        data = resp.json().get("data", {})
        return {
            "ipAddress": data.get("ipAddress"),
            "abuseConfidenceScore": data.get("abuseConfidenceScore"),
            "totalReports": data.get("totalReports"),
            "countryCode": data.get("countryCode"),
            "isp": data.get("isp"),
            "usageType": data.get("usageType"),
            "domain": data.get("domain"),
            "isWhitelisted": data.get("isWhitelisted"),
            "lastReportedAt": data.get("lastReportedAt"),
        }
    except Exception as e:
        return f"Error querying AbuseIPDB for {ip}: {str(e)}"


@mcp.tool("check_url_urlhaus")
async def check_url_urlhaus(url: str, ctx: Context = None):
    """
    Check a URL against abuse.ch URLhaus, a database of URLs used to
    distribute malware.

    Returns whether the URL is known to URLhaus, its threat classification,
    whether it is currently online, and any associated malware tags.
    Use this to judge whether a URL or domain is a known malware host.

    Example usage:
    check_url_urlhaus("http://example.com/badfile.exe")
    """
    try:
        resp = requests.post(
            "https://urlhaus-api.abuse.ch/v1/url/",
            data={"url": url},
            timeout=15,
        )
        resp.raise_for_status()
        data = resp.json()
        if data.get("query_status") == "no_results":
            return {"url": url, "listed": False,
                    "note": "URL not found in URLhaus (no known malware record)."}
        return {
            "url": url,
            "listed": True,
            "threat": data.get("threat"),
            "url_status": data.get("url_status"),
            "date_added": data.get("date_added"),
            "tags": data.get("tags"),
            "reporter": data.get("reporter"),
        }
    except Exception as e:
        return f"Error querying URLhaus for {url}: {str(e)}"


@mcp.tool("geolocate_ip")
async def geolocate_ip(ip: str, ctx: Context = None):
    """
    Geolocate an IP address using the ip-api.com service.

    Returns the country, region, city, latitude/longitude, ISP,
    organization, and ASN for the address. Use this to add context about
    where an IP is hosted and which network operator owns it.

    Example usage:
    geolocate_ip("8.8.8.8")
    """
    try:
        resp = requests.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": "status,message,country,regionName,city,lat,lon,isp,org,as,query"},
            timeout=15,
        )
        resp.raise_for_status()
        data = resp.json()
        if data.get("status") != "success":
            return f"Error geolocating {ip}: {data.get('message', 'unknown error')}"
        return {
            "ip": data.get("query"),
            "country": data.get("country"),
            "region": data.get("regionName"),
            "city": data.get("city"),
            "lat": data.get("lat"),
            "lon": data.get("lon"),
            "isp": data.get("isp"),
            "org": data.get("org"),
            "asn": data.get("as"),
        }
    except Exception as e:
        return f"Error geolocating {ip}: {str(e)}"


if __name__ == "__main__":
    mcp.run(transport="stdio")
