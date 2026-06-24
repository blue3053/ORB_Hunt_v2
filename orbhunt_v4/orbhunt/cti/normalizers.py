import re
import ipaddress
from typing import Tuple, Optional

from orbhunt.schemas.enums import EntityType
from orbhunt.schemas.models import RawIndicator, PositiveIndicator

DOMAIN_PATTERN = re.compile(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")

def classify_entity(value: str) -> EntityType:
    val = value.strip().lower()
    if val.startswith("jarm:"):
        return EntityType.JARM
    if val.startswith("cert_sha256:"):
        return EntityType.CERT_SHA256
    
    # Try IP check
    if ":" in val:
        # Check if bracketed IPv6
        if val.startswith("[") and "]" in val:
            return EntityType.IP_PORT
        # Check if standard IP:port/proto
        parts = val.split(":")
        if len(parts) == 2 and parts[1].split("/")[0].isdigit():
            return EntityType.IP_PORT
        # Otherwise might be IPv6
        try:
            ipaddress.ip_address(val)
            return EntityType.IP
        except ValueError:
            pass
    else:
        try:
            ipaddress.ip_address(val)
            return EntityType.IP
        except ValueError:
            pass

    # Check cert hash (64 hex characters)
    if len(val) == 64 and all(c in "0123456789abcdef" for c in val):
        return EntityType.CERT_SHA256

    # JARM hash (62 hex characters)
    if len(val) == 62 and all(c in "0123456789abcdef" for c in val):
        return EntityType.JARM

    # Domain
    if DOMAIN_PATTERN.match(val):
        return EntityType.FQDN

    return EntityType.UNKNOWN

def normalize_domain(value: str) -> Tuple[str, str, str]:
    """
    Return fqdn, registered_domain, domain_pattern.
    Example: abc.w8510.com -> abc.w8510.com, w8510.com, *.w8510.com
    """
    fqdn = value.lower().strip(".")
    parts = fqdn.split(".")
    if len(parts) >= 2:
        # Simple TLD check
        # e.g., co.uk, com.cn
        if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "gov", "ac", "ne") and len(parts[-1]) == 2:
            registered_domain = ".".join(parts[-3:])
        else:
            registered_domain = ".".join(parts[-2:])
    else:
        registered_domain = fqdn
    
    domain_pattern = f"*.{registered_domain}"
    return fqdn, registered_domain, domain_pattern

def parse_ip_port(value: str) -> Tuple[str, Optional[int], Optional[str]]:
    """Parse ip, port, protocol from ip:port/protocol string."""
    val = value.strip().lower()
    
    # Bracketed IPv6, e.g., [2001:db8::1]:443/tcp
    if val.startswith("[") and "]" in val:
        bracket_idx = val.find("]")
        ip_part = val[1:bracket_idx]
        rest = val[bracket_idx+1:].strip(":")
        port = None
        proto = "tcp"
        if "/" in rest:
            p_parts = rest.split("/")
            port = int(p_parts[0]) if p_parts[0].isdigit() else None
            proto = p_parts[1]
        elif rest.isdigit():
            port = int(rest)
        return ip_part, port, proto

    if ":" in val:
        parts = val.split(":")
        if len(parts) == 2:
            ip_part = parts[0]
            rest = parts[1]
            port = None
            proto = "tcp"
            if "/" in rest:
                p_parts = rest.split("/")
                port = int(p_parts[0]) if p_parts[0].isdigit() else None
                proto = p_parts[1]
            elif rest.isdigit():
                port = int(rest)
            return ip_part, port, proto
            
    # Standalone IP
    return val, None, "tcp"
