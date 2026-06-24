import csv
import os
import json
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Any, Set
from orbhunt.schemas import PositiveLabel, CensysObservation
from orbhunt.censys.client import CensysClient
from orbhunt.censys.response_parsers import parse_censys_host_response
from orbhunt.logging_utils import get_logger

logger = get_logger("adaptive_pivots")

class AdaptivePivots:
    def __init__(self, config: Any, client: CensysClient):
        self.config = config
        self.client = client
        self.registry_path = Path("data_registry/censys_queries.csv")

    def generate_queries_from_seeds(
        self,
        positive_labels: List[PositiveLabel],
        observations: List[CensysObservation]
    ) -> List[Dict[str, Any]]:
        """
        Generates Censys Search V2 query dicts based on fingerprints, JARMs,
        banners, and ASNs seen in positive observations, with strict pruning rules.
        """
        queries = []
        
        # 1. Collect seeds with Pruning (공인 CA 및 에러성 JARM 필터링)
        jarms: Set[str] = set()
        certs: Set[str] = set()
        banners: Set[str] = set()
        
        # 신뢰할 수 있는 공인 CA 및 널리 알려진 Issuer 키워드 차단 목록
        TRUSTED_CA_KEYWORDS = {
            "let's encrypt", "letsencrypt", "digicert", "google trust services",
            "sectigo", "globalsign", "verisign", "godaddy", "cpanel", "comodo"
        }
        
        for obs in observations:
            # JARM Pruning: 0으로만 채워진 핑거프린트 제외
            if obs.tls_jarm:
                clean_jarm = obs.tls_jarm.strip().lower()
                if clean_jarm and not all(c == '0' for c in clean_jarm):
                    jarms.add(obs.tls_jarm)
            
            # Cert Pruning: 공인 CA 및 신뢰기관 발급 제외 (자가 서명은 허용)
            if obs.tls_cert_fingerprint_sha256:
                is_trusted = False
                if not obs.tls_cert_self_signed:
                    issuer_str = str(obs.tls_cert_issuer or "").lower()
                    subject_str = str(obs.tls_cert_subject or "").lower()
                    if any(kw in issuer_str or kw in subject_str for kw in TRUSTED_CA_KEYWORDS):
                        is_trusted = True
                
                if not is_trusted:
                    certs.add(obs.tls_cert_fingerprint_sha256)
                    
            if obs.banner:
                # Extract first word or distinctive keyword if small banner
                words = [w.strip(":,;()[]{}") for w in obs.banner.split() if len(w) > 3]
                if words:
                    banners.add(words[0])

        # Ensure we have at least defaults if no observations
        if not jarms:
            jarms.add("27d3d21b21d21b200021d21b21d21b4431e21b")
        if not certs:
            certs.add("8a5f329910d64a2f8f7c9e011234abcd5678ef01")

        q_idx = 1
        date_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        # Create TLS Cert Fingerprint pivot queries
        for cert in certs:
            q_text = f"host.services.tls.fingerprint_sha256: {cert}"
            queries.append({
                "query_id": f"pivot_cert_{q_idx}",
                "query_family": "cert_fingerprint",
                "query_text": q_text,
                "query_date": date_str,
                "snapshot_id": "api_live",
                "purpose": "Find hosts sharing the positive seed TLS certificate",
                "seed_source": "positive_set",
                "expected_signal": "same_cert",
                "raw_count": 0,
                "dedup_count": 0,
                "notes": f"Certificate pivot for cert {cert[:8]}"
            })
            q_idx += 1

        # Create JARM pivot queries
        for jarm in jarms:
            q_text = f"host.services.jarm.fingerprint: {jarm} and host.services.port > 1024"
            queries.append({
                "query_id": f"pivot_jarm_{q_idx}",
                "query_family": "tls_jarm",
                "query_text": q_text,
                "query_date": date_str,
                "snapshot_id": "api_live",
                "purpose": "Find high-port TLS hosts with matching JARM signature",
                "seed_source": "positive_set",
                "expected_signal": "same_jarm",
                "raw_count": 0,
                "dedup_count": 0,
                "notes": f"JARM pivot for signature {jarm[:8]}"
            })
            q_idx += 1

        # Create Banner pivot queries
        for kw in list(banners)[:3]:  # limit to top 3 keywords to avoid search explosion
            q_text = f"host.services.banner: \"{kw}\" and not host.autonomous_system.name = \"Amazon\" and not host.autonomous_system.name = \"Google\" and not host.autonomous_system.name = \"Microsoft\""
            queries.append({
                "query_id": f"pivot_banner_{q_idx}",
                "query_family": "banner_family",
                "query_text": q_text,
                "query_date": date_str,
                "snapshot_id": "api_live",
                "purpose": "Find hosts with similar banner family outside major clouds",
                "seed_source": "positive_set",
                "expected_signal": "same_banner",
                "raw_count": 0,
                "dedup_count": 0,
                "notes": f"Banner pivot for keyword {kw}"
            })
            q_idx += 1

        return queries

    def execute_and_log_pivots(
        self,
        queries: List[Dict[str, Any]],
        schema_map: Dict[str, str]
    ) -> List[CensysObservation]:
        """
        Executes pivot queries on Censys API in hybrid chunks, parses results,
        performs post-mapping for provenance, logs query metrics, and utilizes caching.
        """
        candidates: List[CensysObservation] = []
        
        # 캐시 경로 정의 및 생성
        cache_dir = Path("data/cache/censys")
        cache_dir.mkdir(parents=True, exist_ok=True)
        
        # registry 파일 경로 준비
        file_exists = self.registry_path.exists()
        self.registry_path.parent.mkdir(parents=True, exist_ok=True)
        
        # 1. 쿼리들을 50개씩 청킹
        chunk_size = 50
        query_chunks = [queries[i:i + chunk_size] for i in range(0, len(queries), chunk_size)]
        
        # 개별 쿼리 성과 기록용 맵 준비 (query_id -> matched_ips)
        individual_matches: Dict[str, Set[str]] = {q["query_id"]: set() for q in queries}
        individual_raw_counts: Dict[str, int] = {q["query_id"]: 0 for q in queries}
        individual_errors: Dict[str, str] = {}
        loaded_from_cache = False

        # 2. 각 청크 실행
        for chunk in query_chunks:
            # 청크 내 쿼리문들을 OR 조건으로 결합
            combined_query = " OR ".join(f"({q['query_text']})" for q in chunk)
            logger.info("Executing hybrid query chunk", count=len(chunk), combined_query=combined_query)
            
            # 쿼리의 MD5 해시 생성 (캐시 키로 활용)
            query_hash = hashlib.md5(combined_query.encode("utf-8")).hexdigest()
            cache_file = cache_dir / f"{query_hash}.json"
            
            hits = []
            chunk_cached = False
            
            # 캐시가 존재하고 7일 이내인지 체크
            if cache_file.exists():
                mtime = cache_file.stat().st_mtime
                age_days = (datetime.now().timestamp() - mtime) / 86400.0
                if age_days <= 7.0:
                    try:
                        with open(cache_file, "r", encoding="utf-8") as cf:
                            cached_data = json.load(cf)
                        hits = cached_data.get("hits", [])
                        chunk_cached = True
                        loaded_from_cache = True
                        logger.info("Loaded query results from cache", cache_file=cache_file.name, hits_count=len(hits))
                    except Exception as e:
                        logger.warning("Failed to read cache file, falling back to API", error=str(e))
            
            # 캐시 미스 또는 로드 실패 시 API 호출
            if not chunk_cached:
                try:
                    res = self.client.search_hosts(combined_query)
                    hits = res.get("result", {}).get("hits", [])
                    # 캐시 쓰기
                    with open(cache_file, "w", encoding="utf-8") as cf:
                        json.dump({"hits": hits, "created_at": datetime.now(timezone.utc).isoformat()}, cf, indent=2)
                    logger.info("Cached query results to file", cache_file=cache_file.name, hits_count=len(hits))
                except Exception as e:
                    logger.error("Failed executing hybrid query chunk on API", combined_query=combined_query, error=str(e))
                    for q in chunk:
                        individual_errors[q["query_id"]] = str(e)
                    continue

            # 3. 결과 파싱 및 사후 매핑 (Post-Mapping)
            seen_ips = set()
            for hit in hits:
                ip = hit.get("ip")
                if not ip or ip in seen_ips:
                    continue
                seen_ips.add(ip)
                
                # CensysObservation 파싱
                obs_list = parse_censys_host_response(
                    raw_response=hit,
                    ip=ip,
                    lookup_time=datetime.now(timezone.utc),
                    schema_map=schema_map,
                    start_window=datetime.now(timezone.utc) - int_delta(15),
                    end_window=datetime.now(timezone.utc) + int_delta(15),
                    input_file_hash=""
                )
                
                # 사후 매핑: 각 관측치(obs)가 청크 내 어떤 지표 특징과 매칭되는지 대조
                for obs in obs_list:
                    matched_any = False
                    for q in chunk:
                        q_family = q["query_family"]
                        import re
                        raw_val = q["query_text"].split(":")[-1].strip()
                        parts = re.split(r'\s+(?:and|or|AND|OR)\s+', raw_val)
                        target_val = parts[0].strip().strip('"').strip("'")
                        
                        is_match = False
                        if q_family == "tls_jarm" and obs.tls_jarm == target_val:
                            is_match = True
                        elif q_family == "cert_fingerprint" and obs.tls_cert_fingerprint_sha256 == target_val:
                            is_match = True
                        elif q_family == "banner_family" and obs.banner and target_val.lower() in obs.banner.lower():
                            is_match = True
                            
                        if is_match:
                            individual_matches[q["query_id"]].add(ip)
                            individual_raw_counts[q["query_id"]] += 1
                            matched_any = True
                            
                            # 관측치에 매칭 성과 라벨 추가
                            orig_labels = obs.labels or ""
                            new_label = f"matched_{q['query_id']}"
                            obs.labels = f"{orig_labels},{new_label}".strip(",")
                            obs.match_type = "pivot_match"
                    
                    if matched_any:
                        candidates.append(obs)

        # 4. 개별 쿼리 성과 메트릭 로깅 및 data_registry 기록
        with open(self.registry_path, "a", newline="", encoding="utf-8") as csvfile:
            fieldnames = [
                "query_id", "query_family", "query_text", "query_date", "snapshot_id",
                "purpose", "seed_source", "expected_signal", "raw_count", "dedup_count", "notes"
            ]
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            if not file_exists or os.path.getsize(self.registry_path) == 0:
                writer.writeheader()
                
            for q in queries:
                q_id = q["query_id"]
                if q_id in individual_errors:
                    q["notes"] = f"Error: {individual_errors[q_id]}"
                    q["raw_count"] = 0
                    q["dedup_count"] = 0
                else:
                    q["raw_count"] = individual_raw_counts[q_id]
                    q["dedup_count"] = len(individual_matches[q_id])
                    q["notes"] = f"Optimized hybrid chunk query. Cache: {loaded_from_cache}"
                
                writer.writerow(q)
                
        return candidates

def int_delta(days: int):
    from datetime import timedelta
    return timedelta(days=days)
