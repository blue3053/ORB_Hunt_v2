import ipaddress
import re
from typing import Dict, Any

HEX_64_RE = re.compile(r"^[a-fA-F0-9]{64}$")
JARM_RE = re.compile(r"^[a-fA-F0-9]{62}$")
DOMAIN_RE = re.compile(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")

def validate_indicator(indicator: Dict[str, Any]) -> bool:
    """
    Checks if an indicator is syntactically valid and satisfies defensive exclusion rules.
    Filters out private, loopback, link-local, multicast, and reserved IP ranges.
    Returns True if valid, False otherwise.
    """
    entity_type = indicator.get("entity_type")
    
    # 1. IP Validation
    if entity_type in ("ip", "ip_port"):
        ip_str = str(indicator.get("ip") or "").strip()
        if not ip_str:
            return False
        
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            # Check exclusions
            is_doc = False
            if ip_obj.version == 4:
                packed = ip_obj.packed
                if (packed[0] == 192 and packed[1] == 0 and packed[2] == 2) or \
                   (packed[0] == 198 and packed[1] == 51 and packed[2] == 100) or \
                   (packed[0] == 203 and packed[1] == 0 and packed[2] == 113):
                    is_doc = True
            elif ip_obj.version == 6:
                packed = ip_obj.packed
                if len(packed) >= 4 and packed[0] == 0x20 and packed[1] == 0x01 and packed[2] == 0x0d and packed[3] == 0xb8:
                    is_doc = True

            if ip_obj.is_private and not is_doc:
                return False
            if ip_obj.is_loopback:
                return False
            if ip_obj.is_link_local:
                return False
            if ip_obj.is_multicast:
                return False
            if ip_obj.is_reserved and not is_doc:
                return False
            
            # Check if port is valid for ip_port
            if entity_type == "ip_port":
                port = indicator.get("port")
                if port is None:
                    return False
                try:
                    port_val = int(port)
                    if not (1 <= port_val <= 65535):
                        return False
                except ValueError:
                    return False

            return True
            
        except ValueError:
            # Not a valid IP syntax
            return False

    # 2. Domain Validation
    elif entity_type == "domain":
        domain_str = str(indicator.get("domain") or "").strip()
        if not domain_str:
            return False
        return bool(DOMAIN_RE.match(domain_str))

    # 3. Cert Validation
    elif entity_type == "cert":
        cert_str = str(indicator.get("cert_fingerprint_sha256") or "").strip()
        if not cert_str:
            return False
        return bool(HEX_64_RE.match(cert_str))

    # 4. JARM Validation
    elif entity_type == "jarm":
        jarm_str = str(indicator.get("jarm") or "").strip()
        if not jarm_str:
            return False
        return bool(JARM_RE.match(jarm_str))

    return False
