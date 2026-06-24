import ipaddress
from typing import Optional

from orbhunt.schemas.models import PositiveIndicator

def is_public_routable_ip(ip: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip)
        # Check standard private / loopback / reserved
        if (ip_obj.is_private or 
            ip_obj.is_loopback or 
            ip_obj.is_link_local or 
            ip_obj.is_multicast or 
            ip_obj.is_reserved or 
            ip_obj.is_unspecified):
            return False
        
        # Additional custom ranges (like documentation ranges in testnets)
        # Testnet 1 (192.0.2.0/24), Testnet 2 (198.51.100.0/24), Testnet 3 (203.0.113.0/24)
        ip_val = int(ip_obj)
        # 192.0.2.0 - 192.0.2.255
        if 3221225984 <= ip_val <= 3221226239:
            return False
        # 198.51.100.0 - 198.51.100.255
        if 3329212416 <= ip_val <= 3329212671:
            return False
        # 203.0.113.0 - 203.0.113.255
        if 3405803776 <= ip_val <= 3405804031:
            return False
            
        return True
    except ValueError:
        return False

def exclusion_reason(ip: Optional[str], fqdn: Optional[str]) -> Optional[str]:
    # Check IP exclusion
    if ip:
        try:
            ip_obj = ipaddress.ip_address(ip)
            if not is_public_routable_ip(ip):
                # documentation ranges checking
                ip_val = int(ip_obj)
                if (3221225984 <= ip_val <= 3221226239 or 
                    3329212416 <= ip_val <= 3329212671 or 
                    3405803776 <= ip_val <= 3405804031):
                    return "reserved_or_documentation_ip"
                return "private_or_non_routable_ip"
        except ValueError:
            return "invalid_ip_format"

    # Check FQDN exclusion
    if fqdn:
        # Basic validation (must have dot, not end with dot)
        if "." not in fqdn or fqdn.endswith("."):
            return "invalid_fqdn_format"

    return None
