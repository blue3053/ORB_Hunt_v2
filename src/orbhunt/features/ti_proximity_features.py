from typing import Optional, Set

def check_same_asn_as_positive(asn: Optional[int], positive_asns: Set[int]) -> bool:
    if asn is None:
        return False
    return asn in positive_asns

def check_same_jarm_as_positive(jarm: Optional[str], positive_jarms: Set[str]) -> bool:
    if not jarm:
        return False
    return jarm in positive_jarms

def check_same_cert_as_positive(fingerprint: Optional[str], positive_fingerprints: Set[str]) -> bool:
    if not fingerprint:
        return False
    return fingerprint in positive_fingerprints
