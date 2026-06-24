from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from orbhunt.schemas import CensysObservation, parse_utc_datetime
from orbhunt.logging_utils import get_logger

logger = get_logger("response_parsers")

def get_nested_val(data: Dict[str, Any], path: str) -> Any:
    """
    Utility to fetch a value from a nested dictionary using dot-separated paths.
    E.g. path='tls.certificate.parsed.fingerprint_sha256'
    """
    parts = path.split(".")
    curr = data
    for p in parts:
        if isinstance(curr, dict) and p in curr:
            curr = curr[p]
        else:
            return None
    return curr

def parse_censys_host_response(
    raw_response: Dict[str, Any],
    ip: str,
    lookup_time: datetime,
    schema_map: Dict[str, str],
    start_window: datetime,
    end_window: datetime,
    input_file_hash: str = "",
    target_port: Optional[int] = None,
    target_protocol: Optional[str] = None,
    indicator_type: Optional[str] = None
) -> List[CensysObservation]:
    """
    Parses a raw Censys v2 Host response dictionary into a list of CensysObservation objects.
    Produces one observation per active service.
    """
    observations = []
    
    result = raw_response.get("result", {})
    if not result:
        # Check if it is search schema or raw view schema
        result = raw_response
        
    host_ip = result.get("ip") or ip
    services = result.get("services", [])
    
    # Extract overall host metadata
    asn = result.get("autonomous_system", {}).get("asn")
    as_name = result.get("autonomous_system", {}).get("name")
    
    location_data = result.get("location", {})
    country = location_data.get("country")
    country_code = location_data.get("country_code")
    city = location_data.get("city")
    location_str = f"{city or ''}, {country or ''}".strip(", ")
    
    # Safe label extraction
    def clean_labels(labels_list):
        cleaned = []
        if not labels_list or not isinstance(labels_list, list):
            return cleaned
        for item in labels_list:
            if isinstance(item, str):
                cleaned.append(item)
            elif isinstance(item, dict):
                val = item.get("name") or item.get("value") or str(item)
                cleaned.append(val)
            else:
                cleaned.append(str(item))
        return cleaned

    # Extract host level labels
    host_labels = clean_labels(result.get("labels", []))
    host_labels_str = ",".join(host_labels) if host_labels else None

    # If no services are found, create a placeholder observation with basic metadata
    if not services:
        obs_time = parse_utc_datetime(result.get("last_updated_at")) or datetime.now(timezone.utc)
        in_window = start_window <= obs_time <= end_window
        obs = CensysObservation(
            entity_key=f"{host_ip}::tcp",
            ip=host_ip,
            port=0,
            protocol="tcp",
            lookup_time=lookup_time,
            observation_time=obs_time,
            matched_time_window=in_window,
            match_type="ip_only_all_services" if not indicator_type else "observable_match",
            asn=asn,
            as_name=as_name,
            country=country_code or country,
            location=location_str,
            labels=host_labels_str,
            parsed_ok=True,
            provenance_pipeline_execution_time=datetime.now(timezone.utc),
            provenance_input_file_hashes=input_file_hash
        )
        return [obs]

    for service in services:
        port = service.get("port", 0)
        proto = (service.get("transport_protocol") or "TCP").upper()
        service_name = service.get("service_name")
        banner = service.get("banner")
        
        # HTTP Title if available
        http_title = None
        if "http" in service:
            http_title = service["http"].get("response", {}).get("html_title")

        # Parse observation time for this service
        obs_time = parse_utc_datetime(service.get("observed_at") or result.get("last_updated_at")) or datetime.now(timezone.utc)
        in_window = start_window <= obs_time <= end_window

        # Extract TLS details using schema_map paths
        jarm = None
        cert_fingerprint = None
        cert_not_before = None
        cert_not_after = None
        cert_validity_days = None
        cert_validity_le_30d = None
        cert_validity_le_90d = None
        cert_expired_at_observation_time = None
        cert_not_yet_valid_at_observation_time = None
        cert_self_signed = None
        cert_subject = None
        cert_issuer = None
        
        parsed_ok = True
        parse_errors = []
        
        try:
            # TLS/JARM Extraction
            jarm_path = schema_map.get("tls_jarm") or schema_map.get("jarm") or "tls.jarm"
            jarm = get_nested_val(service, jarm_path)
            
            # Certificate parameters
            cert_fp_path = schema_map.get("tls_cert_fingerprint") or schema_map.get("cert_fingerprint") or "tls.certificate.parsed.fingerprint_sha256"
            cert_fingerprint = get_nested_val(service, cert_fp_path)
            
            not_before_path = schema_map.get("tls_cert_not_before") or schema_map.get("cert_not_before") or "tls.certificate.parsed.validity.start"
            not_before_val = get_nested_val(service, not_before_path)
            if not_before_val:
                cert_not_before = parse_utc_datetime(not_before_val)

            not_after_path = schema_map.get("tls_cert_not_after") or schema_map.get("cert_not_after") or "tls.certificate.parsed.validity.end"
            not_after_val = get_nested_val(service, not_after_path)
            if not_after_val:
                cert_not_after = parse_utc_datetime(not_after_val)

            if cert_not_before and cert_not_after:
                cert_validity_days = float((cert_not_after - cert_not_before).days)
                cert_validity_le_30d = (cert_validity_days <= 30.0)
                cert_validity_le_90d = (cert_validity_days <= 90.0)
                if obs_time:
                    cert_expired_at_observation_time = (obs_time > cert_not_after)
                    cert_not_yet_valid_at_observation_time = (obs_time < cert_not_before)
                
            subject_path = schema_map.get("tls_cert_subject") or schema_map.get("cert_subject") or "tls.certificate.parsed.subject.dn"
            cert_subject = get_nested_val(service, subject_path)
            
            issuer_path = schema_map.get("tls_cert_issuer") or schema_map.get("cert_issuer") or "tls.certificate.parsed.issuer.dn"
            cert_issuer = get_nested_val(service, issuer_path)
            
            if cert_subject and cert_issuer:
                s_dn = str(cert_subject).strip().lower()
                i_dn = str(cert_issuer).strip().lower()
                cert_self_signed = (s_dn == i_dn)
            
        except Exception as e:
            parsed_ok = False
            parse_errors.append(f"TLS parsing error: {e}")

        # Combine service and host labels
        svc_labels = clean_labels(service.get("labels", []))
        combined_labels = list(set(host_labels + svc_labels))
        combined_labels_str = ",".join(combined_labels) if combined_labels else None

        # Determine match type
        match_type = None
        if indicator_type in ("cert", "jarm"):
            match_type = "observable_match"
        elif target_port is not None:
            target_proto_str = str(target_protocol or "tcp").lower()
            if port == target_port and proto.lower() == target_proto_str:
                match_type = "exact_service_match"
            else:
                match_type = "host_other_service"
        else:
            match_type = "ip_only_all_services"

        obs = CensysObservation(
            entity_key=f"{host_ip}:{port}:{proto.lower()}",
            ip=host_ip,
            port=port,
            protocol=proto.lower(),
            lookup_time=lookup_time,
            observation_time=obs_time,
            matched_time_window=in_window,
            censys_snapshot_id=raw_response.get("snapshot_id"),
            raw_response_path=None,  # will be set when writing raw JSONL
            match_type=match_type,
            service_name=service_name,
            transport=proto,
            banner=banner,
            http_title=http_title,
            tls_jarm=jarm,
            tls_cert_fingerprint_sha256=cert_fingerprint,
            tls_cert_not_before=cert_not_before,
            tls_cert_not_after=cert_not_after,
            tls_cert_validity_days=cert_validity_days,
            tls_cert_validity_le_30d=cert_validity_le_30d,
            tls_cert_validity_le_90d=cert_validity_le_90d,
            tls_cert_expired_at_observation_time=cert_expired_at_observation_time,
            tls_cert_not_yet_valid_at_observation_time=cert_not_yet_valid_at_observation_time,
            tls_cert_self_signed=cert_self_signed,
            tls_cert_subject=cert_subject,
            tls_cert_issuer=cert_issuer,
            asn=asn,
            as_name=as_name,
            country=country_code or country,
            location=location_str,
            labels=combined_labels_str,
            parsed_ok=parsed_ok,
            parse_errors="; ".join(parse_errors) if parse_errors else None,
            provenance_pipeline_execution_time=datetime.now(timezone.utc),
            provenance_input_file_hashes=input_file_hash
        )
        observations.append(obs)
        
    return observations
