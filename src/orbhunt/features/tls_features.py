from typing import Optional, Set, List

def check_has_high_port_tls(port: int, transport: Optional[str], jarm: Optional[str], common_ports: Optional[List[int]] = None) -> bool:
    if not transport or not jarm:
        return False
    if common_ports is None:
        common_ports = [443, 8443, 9443, 9444]
    return port > 1024 and transport.upper() == "TCP" and port not in common_ports

def check_cert_validity_le_30d(validity_days: Optional[float]) -> bool:
    if validity_days is None:
        return False
    return validity_days <= 30.0

def check_cert_validity_le_90d(validity_days: Optional[float]) -> bool:
    if validity_days is None:
        return False
    return validity_days <= 90.0

def check_cert_self_signed(subject: Optional[str], issuer: Optional[str]) -> bool:
    if not subject or not issuer:
        return False
    # Clean whitespace and capitalization for comparison
    s = subject.strip().lower()
    i = issuer.strip().lower()
    return s == i

def check_cert_seen_in_positive(fingerprint: Optional[str], positive_fingerprints: Set[str]) -> bool:
    if not fingerprint:
        return False
    return fingerprint in positive_fingerprints

def check_jarm_seen_in_positive(jarm: Optional[str], positive_jarms: Set[str]) -> bool:
    if not jarm:
        return False
    return jarm in positive_jarms
