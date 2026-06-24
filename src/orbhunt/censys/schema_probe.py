import json
from pathlib import Path
from typing import Dict, Any, List, Optional
from orbhunt.censys.client import CensysClient
from orbhunt.logging_utils import get_logger

logger = get_logger("schema_probe")

# Default schema map assuming standard Censys search v2 structure
DEFAULT_SCHEMA_MAP = {
    "services": "services",
    "port": "port",
    "protocol": "transport_protocol",
    "transport": "transport_protocol",
    "service_name": "service_name",
    "banner": "banner",
    "http_title": "http.response.html_title",
    "tls_jarm": "tls.jarm",
    "tls_cert_fingerprint": "tls.certificate.parsed.fingerprint_sha256",
    "tls_cert_not_before": "tls.certificate.parsed.validity.start",
    "tls_cert_not_after": "tls.certificate.parsed.validity.end",
    "tls_cert_subject": "tls.certificate.parsed.subject.dn",
    "tls_cert_issuer": "tls.certificate.parsed.issuer.dn",
    "asn": "autonomous_system.asn",
    "as_name": "autonomous_system.name",
    "country": "location.country_code",
    "labels": "labels",
    "observed_at": "observed_at"
}

def get_nested_paths(data: Any, prefix: str = "") -> List[str]:
    paths = []
    if isinstance(data, dict):
        for k, v in data.items():
            curr = f"{prefix}.{k}" if prefix else k
            paths.append(curr)
            paths.extend(get_nested_paths(v, curr))
    elif isinstance(data, list) and data:
        # Check first element of list
        paths.extend(get_nested_paths(data[0], prefix))
    return paths

def probe_censys_schema(sample_path_or_data: Any = None) -> Dict[str, str]:
    """
    Loads a sample Censys response, detects paths for core fields, and writes
    the map to data/interim/censys_schema_map.json.
    """
    data = None
    if isinstance(sample_path_or_data, dict):
        data = sample_path_or_data
    elif sample_path_or_data:
        try:
            p = Path(sample_path_or_data)
            if p.exists():
                with open(p, "r", encoding="utf-8") as f:
                    if p.suffix == ".jsonl" or p.name.endswith(".jsonl"):
                        line = f.readline()
                        if line:
                            data = json.loads(line)
                    else:
                        data = json.load(f)
        except Exception as e:
            logger.warning("Failed to load sample from file path", path=str(sample_path_or_data), error=str(e))

    # Fallback to local files if no data was provided
    if not data:
        for p_str in ["data/raw/censys_responses.jsonl", "data/raw/censys/snapshots/snapshot.jsonl"]:
            p = Path(p_str)
            if p.exists():
                try:
                    with open(p, "r", encoding="utf-8") as f:
                        line = f.readline()
                        if line:
                            data = json.loads(line)
                            break
                except Exception:
                    pass

    # Fallback to standard mock response
    if not data:
        data = {
            "ip": "8.8.8.8",
            "autonomous_system": {"asn": 15169, "name": "Google LLC"},
            "location": {"country": "United States", "country_code": "US"},
            "last_updated_at": "2026-06-16T00:00:00Z",
            "labels": ["dns", "google"],
            "services": [
                {
                    "port": 443,
                    "transport_protocol": "TCP",
                    "service_name": "HTTP",
                    "observed_at": "2026-06-16T00:00:00Z",
                    "banner": "mock banner",
                    "http": {"response": {"html_title": "Google"}},
                    "tls": {
                        "jarm": "27d3d21b",
                        "certificate": {
                            "parsed": {
                                "fingerprint_sha256": "abcdef",
                                "validity": {"start": "2026-01-01", "end": "2026-12-31"},
                                "subject": {"dn": "CN=google.com"},
                                "issuer": {"dn": "CN=Google CA"}
                            }
                        }
                    }
                }
            ]
        }

    # Extract all top-level paths
    top_paths = get_nested_paths(data)
    
    # Extract service-level paths (relative to a service)
    services = data.get("services", [])
    service_paths = []
    if services and isinstance(services, list) and isinstance(services[0], dict):
        service_paths = get_nested_paths(services[0])

    schema_map = DEFAULT_SCHEMA_MAP.copy()

    # Match top level
    for p in top_paths:
        if p.endswith("autonomous_system.asn"):
            schema_map["asn"] = p
        elif p.endswith("autonomous_system.name"):
            schema_map["as_name"] = p
        elif p.endswith("location.country_code") or p.endswith("location.country"):
            schema_map["country"] = p
        elif p == "labels" or p.endswith(".labels"):
            schema_map["labels"] = p

    # Match service level
    for sp in service_paths:
        if sp == "port":
            schema_map["port"] = sp
        elif sp == "transport_protocol" or sp == "protocol":
            schema_map["protocol"] = sp
            schema_map["transport"] = sp
        elif sp == "service_name":
            schema_map["service_name"] = sp
        elif sp == "banner":
            schema_map["banner"] = sp
        elif sp.endswith("http.response.html_title") or sp.endswith("html_title"):
            schema_map["http_title"] = sp
        elif sp.endswith("tls.jarm") or sp == "jarm":
            schema_map["tls_jarm"] = sp
        
        # Check certificate fingerprint path variations
        elif sp.endswith("fingerprint_sha256"):
            schema_map["tls_cert_fingerprint"] = sp
        elif sp.endswith("validity.start") or sp.endswith("validity.start_time"):
            schema_map["tls_cert_not_before"] = sp
        elif sp.endswith("validity.end") or sp.endswith("validity.end_time"):
            schema_map["tls_cert_not_after"] = sp
        elif sp.endswith("subject.dn") or sp.endswith("subject_dn"):
            schema_map["tls_cert_subject"] = sp
        elif sp.endswith("issuer.dn") or sp.endswith("issuer_dn"):
            schema_map["tls_cert_issuer"] = sp
        elif sp == "observed_at" or sp == "timestamp" or sp == "last_observed":
            schema_map["observed_at"] = sp

    # Write mapped schema to data/interim/censys_schema_map.json
    out_path = Path("data/interim/censys_schema_map.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(schema_map, f, indent=2)

    logger.info("Executed probe_censys_schema", schema_map=schema_map)
    return schema_map

class SchemaProbe:
    def __init__(self, client: CensysClient):
        self.client = client
        self.schema_map = DEFAULT_SCHEMA_MAP.copy()

    def probe_api_fields(self) -> Dict[str, str]:
        # Backward compatibility wrapper
        self.schema_map = probe_censys_schema()
        return self.schema_map
