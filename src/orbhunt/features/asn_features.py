from typing import Optional

# Keywords for classifications
CLOUD_CDN_KEYWORDS = [
    "aws", "amazon", "google", "microsoft", "azure", "cloudflare", "fastly", 
    "digitalocean", "linode", "vultr", "hetzner", "ovh", "hosting", "server", "cdn",
    "datacenter", "leaseweb", "choopa", "m247", "servers", "colocation"
]

RESIDENTIAL_KEYWORDS = [
    "telecom", "broadband", "residential", "charter", "comcast", "verizon", "at&t", 
    "orange", "comunicaciones", "isp", "home", "fiber", "adsl", "dial", "pool", "dynamic",
    "cable", "residential", "dsl"
]

VPN_KEYWORDS = [
    "m247", "nordvpn", "expressvpn", "surfshark", "mullvad", "proton", "cyberghost", 
    "hide", "ipvanish", "vypr", "tunnelbear", "purevpn", "privateinternet"
]

def check_is_residential(as_name: Optional[str]) -> bool:
    if not as_name:
        return False
    name_lower = as_name.lower()
    return any(kw in name_lower for kw in RESIDENTIAL_KEYWORDS)

def check_is_cloud_or_cdn(as_name: Optional[str]) -> bool:
    if not as_name:
        return False
    name_lower = as_name.lower()
    return any(kw in name_lower for kw in CLOUD_CDN_KEYWORDS)

def check_is_tor_exit(labels: Optional[str], as_name: Optional[str]) -> bool:
    labels_lower = (labels or "").lower()
    as_lower = (as_name or "").lower()
    return "tor" in labels_lower or "tor-exit" in labels_lower or "tor exit" in as_lower

def check_is_known_vpn(as_name: Optional[str], labels: Optional[str]) -> bool:
    name_lower = (as_name or "").lower()
    labels_lower = (labels or "").lower()
    if any(kw in name_lower for kw in VPN_KEYWORDS):
        return True
    return "vpn" in labels_lower
