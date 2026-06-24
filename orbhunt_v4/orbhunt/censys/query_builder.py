from typing import Dict
from orbhunt.schemas.enums import PivotType
from orbhunt.schemas.models import ClusterPivot

def build_query_for_pivot(pivot: ClusterPivot, templates: Dict[str, str]) -> str:
    p_type = pivot.pivot_type
    val = pivot.pivot_value
    
    if p_type == PivotType.CERT_SHA256:
        return templates["cert_sha256"].format(value=val)
    elif p_type == PivotType.FQDN:
        return templates["fqdn"].format(value=val)
    elif p_type == PivotType.REGISTERED_DOMAIN:
        return templates["registered_domain"].format(value=val)
    elif p_type == PivotType.DOMAIN_PATTERN:
        return templates["domain_pattern"].format(value=val)
    elif p_type == PivotType.JARM:
        return templates["jarm"].format(value=val)
    elif p_type == PivotType.PORT_PROTOCOL:
        if "/" in val:
            port, proto = val.split("/", 1)
        else:
            port, proto = val, "tcp"
        return templates["port_protocol"].format(port=port, proto=proto)
    else:
        raise ValueError(f"Unsupported pivot type for Censys query: {p_type}")
