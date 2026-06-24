from datetime import datetime, timedelta, timezone
from typing import Tuple, Optional, List, Dict, Any
from orbhunt.schemas import RawIndicator, CensysObservation
from orbhunt.config import AppConfig
from orbhunt.censys.client import CensysClient
from orbhunt.censys.response_parsers import parse_censys_host_response
from orbhunt.logging_utils import get_logger

logger = get_logger("historical_lookup")

class HistoricalLookup:
    def __init__(self, config: AppConfig, client: CensysClient):
        self.config = config
        self.client = client
        self.hist_cfg = config.censys.get("historical_matching", {})

    def get_lookup_window(self, ind: RawIndicator) -> Tuple[Optional[datetime], Optional[datetime], str]:
        """
        Determines the lookup window around first_seen, last_seen, or publication_date.
        Returns (start_time, end_time, time_anchor_confidence)
        """
        days_before = self.hist_cfg.get("default_window_days_before", 7)
        days_after = self.hist_cfg.get("default_window_days_after", 7)
        
        fallback_before = self.hist_cfg.get("publication_fallback_days_before", 30)
        fallback_after = self.hist_cfg.get("publication_fallback_days_after", 7)

        if ind.first_seen:
            start = ind.first_seen - timedelta(days=days_before)
            end = ind.first_seen + timedelta(days=days_after)
            confidence = "high"
        elif ind.last_seen:
            start = ind.last_seen - timedelta(days=14)
            end = ind.last_seen + timedelta(days=1)
            confidence = "medium"
        elif ind.publication_date:
            start = ind.publication_date - timedelta(days=fallback_before)
            end = ind.publication_date + timedelta(days=fallback_after)
            confidence = "low"
        else:
            return None, None, "none"

        return start, end, confidence

    def is_in_window(self, obs_time: datetime, start: datetime, end: datetime) -> bool:
        return start <= obs_time <= end

    def lookup_indicator(self, ind: RawIndicator, schema_map: Dict[str, str]) -> List[CensysObservation]:
        """
        Performs historical lookup via the Censys API.
        If it's an IP, retrieves the host view. If it's a Cert/JARM observable,
        queries via Censys Search API to locate matching hosts.
        """
        is_ip = ind.indicator_type in ("ip", "ip:port", "ip_port")
        
        start_window, end_window, confidence = self.get_lookup_window(ind)
        if start_window is None:
            logger.warning("Skipping lookup: no valid date found on indicator.", indicator=ind.indicator_value)
            return []

        ref_time = ind.first_seen or ind.last_seen or ind.publication_date or datetime.now(timezone.utc)
        ref_time_str = ref_time.strftime("%Y-%m-%dT%H:%M:%SZ")

        if is_ip:
            ip = ind.indicator_value
            logger.info("Executing Censys historical lookup by IP", ip=ip, ref_time=ref_time_str)
            try:
                raw_response = self.client.view_host(ip, at_time=ref_time_str)
                observations = parse_censys_host_response(
                    raw_response=raw_response,
                    ip=ip,
                    lookup_time=datetime.now(timezone.utc),
                    schema_map=schema_map,
                    start_window=start_window,
                    end_window=end_window,
                    input_file_hash=ind.provenance_input_file_hashes,
                    target_port=ind.port,
                    target_protocol=ind.protocol,
                    indicator_type=ind.indicator_type
                )
                return observations
            except Exception as e:
                logger.error("Error during historical host view query", ip=ip, error=str(e))
                err_obs = CensysObservation(
                    entity_key=f"{ip}:{ind.port or ''}:{ind.protocol or 'tcp'}",
                    ip=ip,
                    port=ind.port or 0,
                    protocol=ind.protocol or "tcp",
                    lookup_time=datetime.now(timezone.utc),
                    observation_time=ref_time,
                    matched_time_window=False,
                    match_type="exact_service_match" if ind.port else "ip_only_all_services",
                    parsed_ok=False,
                    parse_errors=str(e),
                    provenance_input_file_hashes=ind.provenance_input_file_hashes
                )
                return [err_obs]
        else:
            obs_type = ind.indicator_type
            val = ind.indicator_value
            logger.info("Executing Censys search by observable", type=obs_type, value=val, ref_time=ref_time_str)
            
            # Formulate search query based on observable type
            if obs_type in ("cert", "cert_fingerprint_sha256", "cert_fingerprint"):
                q = f"host.services.tls.fingerprint_sha256: {val}"
            elif obs_type == "jarm":
                q = f"host.services.jarm.fingerprint: {val}"
            else:
                q = f"host.services.banner: {val}"


            try:
                raw_search = self.client.search_hosts(q, limit=100)
                hits = raw_search.get("result", {}).get("hits", [])
                
                observations = []
                for hit in hits:
                    hit_ip = hit.get("ip")
                    obs_list = parse_censys_host_response(
                        raw_response=hit,
                        ip=hit_ip,
                        lookup_time=datetime.now(timezone.utc),
                        schema_map=schema_map,
                        start_window=start_window,
                        end_window=end_window,
                        input_file_hash=ind.provenance_input_file_hashes,
                        indicator_type=ind.indicator_type
                    )
                    # Filter observations to only include those matching the cert/JARM observable
                    for o in obs_list:
                        if obs_type in ("cert", "cert_fingerprint_sha256", "cert_fingerprint"):
                            if o.tls_cert_fingerprint_sha256 == val:
                                observations.append(o)
                        elif obs_type == "jarm":
                            if o.tls_jarm == val:
                                observations.append(o)
                        else:
                            observations.append(o)
                return observations
            except Exception as e:
                logger.error("Error during search lookup query", query=q, error=str(e))
                err_obs = CensysObservation(
                    entity_key=f"observable:{val}",
                    ip="",
                    port=0,
                    protocol="tcp",
                    lookup_time=datetime.now(timezone.utc),
                    observation_time=ref_time,
                    matched_time_window=False,
                    match_type="observable_match",
                    parsed_ok=False,
                    parse_errors=str(e),
                    provenance_input_file_hashes=ind.provenance_input_file_hashes
                )
                return [err_obs]

    def lookup_indicators_bulk(
        self,
        indicators: List[RawIndicator],
        schema_map: Dict[str, str]
    ) -> List[CensysObservation]:
        """
        Performs bulk historical lookup for IP indicators in 50-indicator chunks
        using CenQL OR queries. Non-IP or invalid indicators are skipped.
        """
        ip_indicators = [
            ind for ind in indicators 
            if ind.indicator_type in ("ip", "ip:port", "ip_port") and ind.indicator_value
        ]
        
        if not ip_indicators:
            return []
            
        observations: List[CensysObservation] = []
        chunk_size = 50
        
        # Build lookup dict mapping IP -> List of RawIndicators
        ind_map: Dict[str, List[RawIndicator]] = {}
        for ind in ip_indicators:
            ind_map.setdefault(ind.indicator_value, []).append(ind)
            
        ip_list = list(ind_map.keys())
        chunks = [ip_list[i:i + chunk_size] for i in range(0, len(ip_list), chunk_size)]
        
        for chunk in chunks:
            expr_list = [f'host.ip = "{ip}"' for ip in chunk]
            query = " or ".join(expr_list)
            logger.info("Executing bulk Censys lookup for IP indicators", chunk_count=len(chunk), query=query)
            
            try:
                res = self.client.search_hosts(query, limit=100)
                hits = res.get("result", {}).get("hits", [])
                
                returned_ips = set()
                
                for hit in hits:
                    hit_ip = hit.get("ip")
                    if not hit_ip or hit_ip not in ind_map:
                        continue
                        
                    returned_ips.add(hit_ip)
                    
                    for ind in ind_map[hit_ip]:
                        start_window, end_window, _ = self.get_lookup_window(ind)
                        if start_window is None:
                            continue
                            
                        obs_list = parse_censys_host_response(
                            raw_response=hit,
                            ip=hit_ip,
                            lookup_time=datetime.now(timezone.utc),
                            schema_map=schema_map,
                            start_window=start_window,
                            end_window=end_window,
                            input_file_hash=ind.provenance_input_file_hashes,
                            target_port=ind.port,
                            target_protocol=ind.protocol,
                            indicator_type=ind.indicator_type
                        )
                        observations.extend(obs_list)
                
                missing_ips = set(chunk) - returned_ips
                for m_ip in missing_ips:
                    for ind in ind_map[m_ip]:
                        ref_time = ind.first_seen or ind.last_seen or ind.publication_date or datetime.now(timezone.utc)
                        err_obs = CensysObservation(
                            entity_key=f"{m_ip}:{ind.port or ''}:{ind.protocol or 'tcp'}",
                            ip=m_ip,
                            port=ind.port or 0,
                            protocol=ind.protocol or "tcp",
                            lookup_time=datetime.now(timezone.utc),
                            observation_time=ref_time,
                            matched_time_window=False,
                            match_type="exact_service_match" if ind.port else "ip_only_all_services",
                            parsed_ok=False,
                            parse_errors="IP indicator not found in Censys Search results",
                            provenance_input_file_hashes=ind.provenance_input_file_hashes
                        )
                        observations.append(err_obs)
                        
            except Exception as e:
                logger.error("Error during bulk lookup query", query=query, error=str(e))
                for m_ip in chunk:
                    for ind in ind_map[m_ip]:
                        ref_time = ind.first_seen or ind.last_seen or ind.publication_date or datetime.now(timezone.utc)
                        err_obs = CensysObservation(
                            entity_key=f"{m_ip}:{ind.port or ''}:{ind.protocol or 'tcp'}",
                            ip=m_ip,
                            port=ind.port or 0,
                            protocol=ind.protocol or "tcp",
                            lookup_time=datetime.now(timezone.utc),
                            observation_time=ref_time,
                            matched_time_window=False,
                            match_type="exact_service_match" if ind.port else "ip_only_all_services",
                            parsed_ok=False,
                            parse_errors=f"Bulk search query exception: {e}",
                            provenance_input_file_hashes=ind.provenance_input_file_hashes
                        )
                        observations.append(err_obs)
                        
        return observations
