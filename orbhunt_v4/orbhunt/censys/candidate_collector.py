import hashlib
import pandas as pd
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional

from orbhunt.schemas.models import CensysCandidateObservation, ClusterPivot
from orbhunt.schemas.enums import PivotType
from orbhunt.censys.client import CensysClient
from orbhunt.censys.query_cache import QueryCache
from orbhunt.censys.query_builder import build_query_for_pivot

def get_nested_val(data: Dict[str, Any], path: str) -> Any:
    parts = path.split(".")
    curr = data
    for p in parts:
        if isinstance(curr, dict) and p in curr:
            curr = curr[p]
        else:
            return None
    return curr

def parse_censys_results(
    raw_results: List[Dict[str, Any]],
    orb_cluster_id: str,
    pivot_id: str,
    pivot_type: PivotType,
    pivot_value: str
) -> List[CensysCandidateObservation]:
    observations = []
    
    for hit in raw_results:
        # Check overall host fields
        ip = hit.get("ip")
        if not ip:
            continue
            
        # Overall host dns names
        dns_names = hit.get("dns", {}).get("names") or hit.get("names") or []
        if isinstance(dns_names, str):
            dns_names = [dns_names]
            
        asn = hit.get("autonomous_system", {}).get("asn")
        asn_name = hit.get("autonomous_system", {}).get("name")
        country = hit.get("location", {}).get("country_code") or hit.get("location", {}).get("country")
        
        # Look inside services
        services = hit.get("services", [])
        
        if not services:
            # Create a basic observation if no services listed
            obs_time = datetime.now(timezone.utc)
            cand_id = f"cand_{hash(f'{ip}_0') & 0xffffff:06x}"
            observations.append(CensysCandidateObservation(
                candidate_id=cand_id,
                orb_cluster_id=orb_cluster_id,
                pivot_id=pivot_id,
                pivot_type=pivot_type,
                pivot_value=pivot_value,
                ip=ip,
                port=None,
                protocol="tcp",
                service_name=None,
                dns_names=dns_names,
                cert_sha256=None,
                jarm=None,
                favicon_hash=None,
                http_title=None,
                http_banner=None,
                asn=asn,
                asn_name=asn_name,
                country=country,
                observed_at=obs_time
            ))
            continue
            
        for idx, svc in enumerate(services):
            port = svc.get("port")
            proto = svc.get("transport_protocol") or "tcp"
            service_name = svc.get("service_name")
            
            # Extracts Cert/Jarm
            cert_sha256 = get_nested_val(svc, "tls.certificate.parsed.fingerprint_sha256") or get_nested_val(svc, "tls.certificates.leaf_data.fingerprint")
            jarm = get_nested_val(svc, "tls.jarm.fingerprint") or get_nested_val(svc, "jarm")
            
            # HTTP features
            http_title = get_nested_val(svc, "http.response.html_title") or get_nested_val(svc, "http.response.title")
            http_banner = svc.get("banner")
            favicon_hash = get_nested_val(svc, "http.response.favicon.hash")
            
            obs_time_str = svc.get("observed_at")
            if obs_time_str:
                try:
                    obs_time = datetime.fromisoformat(obs_time_str.replace("Z", "+00:00"))
                except ValueError:
                    obs_time = datetime.now(timezone.utc)
            else:
                obs_time = datetime.now(timezone.utc)
                
            cand_id = f"cand_{hash(f'{ip}_{port}') & 0xffffff:06x}"
            
            observations.append(CensysCandidateObservation(
                candidate_id=cand_id,
                orb_cluster_id=orb_cluster_id,
                pivot_id=pivot_id,
                pivot_type=pivot_type,
                pivot_value=pivot_value,
                ip=ip,
                port=port,
                protocol=proto.lower(),
                service_name=service_name,
                dns_names=dns_names,
                cert_sha256=cert_sha256,
                jarm=jarm,
                favicon_hash=favicon_hash,
                http_title=http_title,
                http_banner=http_banner,
                asn=asn,
                asn_name=asn_name,
                country=country,
                observed_at=obs_time
            ))

    return observations

def collect_candidates(
    queries: pd.DataFrame,
    client: CensysClient,
    cache: QueryCache,
    templates: Dict[str, str]
) -> pd.DataFrame:
    rows = []
    
    for _, q in queries.iterrows():
        # Build query hash
        query_hash = cache.compute_hash(q.query)
        
        result = cache.get(query_hash)
        if result is None:
            # Query client
            result = client.search(q.query)
            cache.set(query_hash, result)

        p_type_enum = PivotType(q.pivot_type)
        
        observations = parse_censys_results(
            raw_results=result,
            orb_cluster_id=q.orb_cluster_id,
            pivot_id=q.pivot_id,
            pivot_type=p_type_enum,
            pivot_value=q.pivot_value
        )
        rows.extend(observations)

    # Deduplicate candidate observations by candidate_id & orb_cluster_id
    unique_obs: Dict[str, CensysCandidateObservation] = {}
    for o in rows:
        key = f"{o.candidate_id}_{o.orb_cluster_id}"
        if key not in unique_obs:
            unique_obs[key] = o
            
    return pd.DataFrame([r.model_dump() for r in unique_obs.values()])
