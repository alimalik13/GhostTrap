import socket
import ipaddress
import requests
import threading
from config import Config
from utils.logger import logger
from database.db import get_db, update_attacker_profile

def is_private_ip(ip):
    """Returns True if the IP is a loopback or private range."""
    try:
        ip_obj = ipaddress.ip_address(ip)
        return ip_obj.is_private or ip_obj.is_loopback
    except ValueError:
        return True

def get_reverse_dns(ip):
    """Performs a reverse DNS lookup with a socket timeout safety wrapper."""
    old_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(1.5)
        name, _, _ = socket.gethostbyaddr(ip)
        return name
    except Exception:
        return "Unknown"
    finally:
        socket.setdefaulttimeout(old_timeout)

def enrich_ip(ip):
    """
    Enriches an IP with geolocation, ASN, ISP, and reverse DNS.
    Uses local cache to avoid API throttling.
    """
    if not Config.ENRICHMENT_ENABLED:
        logger.debug(f"IP enrichment is disabled. Skipping {ip}.")
        return None

    # Check cache first
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT country, isp FROM attacker_profiles WHERE ip = ?", (ip,))
        row = cursor.fetchone()
        if row and row['country'] != 'Unknown' and row['isp'] != 'Unknown':
            logger.debug(f"Cache hit for IP enrichment: {ip}")
            return

    # Check if local/private IP
    if is_private_ip(ip):
        rdns = get_reverse_dns(ip)
        logger.info(f"Local IP detected: {ip}. Skipping API lookup.")
        update_attacker_profile(
            ip=ip,
            country="Local Loopback",
            country_code="LCL",
            city="Local",
            asn="N/A",
            isp="Internal Network",
            latitude=0.0,
            longitude=0.0,
            reverse_dns=rdns
        )
        return

    logger.info(f"Enriching IP in background: {ip}")
    
    # Defaults in case of failure
    country = "Unknown"
    country_code = "XX"
    city = "Unknown"
    asn = "Unknown"
    isp = "Unknown"
    latitude = 0.0
    longitude = 0.0
    rdns = "Unknown"

    # 1. Reverse DNS
    rdns = get_reverse_dns(ip)

    # 2. GeoIP and ISP/ASN Lookup
    try:
        # Use ip-api.com (free, no API key required)
        url = f"http://ip-api.com/json/{ip}"
        response = requests.get(url, timeout=3.0)
        if response.status_code == 200:
            data = response.json()
            if data.get("status") == "success":
                country = data.get("country", "Unknown")
                country_code = data.get("countryCode", "XX")
                city = data.get("city", "Unknown")
                
                # Combine ASN and Org/Company name for full context
                as_info = data.get("as", "")
                org_info = data.get("org", "")
                
                if as_info and org_info:
                    asn = f"{as_info} ({org_info})"
                elif as_info:
                    asn = as_info
                elif org_info:
                    asn = org_info
                else:
                    asn = "Unknown"
                    
                isp = data.get("isp", "Unknown")
                latitude = float(data.get("lat", 0.0))
                longitude = float(data.get("lon", 0.0))
            else:
                logger.warning(f"IP-API returned fail for {ip}: {data.get('message', 'No details')}")
    except Exception as e:
        logger.error(f"Failed to fetch GeoIP data for {ip}: {e}")

    # Write profile details to database
    update_attacker_profile(
        ip=ip,
        country=country,
        country_code=country_code,
        city=city,
        asn=asn,
        isp=isp,
        latitude=latitude,
        longitude=longitude,
        reverse_dns=rdns
    )
    logger.info(f"Enrichment completed for {ip} -> {country}, {isp}")

def enrich_ip_async(ip):
    """Spawns a daemon thread to run the enrichment asynchronously."""
    thread = threading.Thread(target=enrich_ip, args=(ip,), daemon=True)
    thread.start()
