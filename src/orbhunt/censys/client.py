import os
import time
from typing import Dict, Any, Optional
from orbhunt.config import AppConfig
from orbhunt.logging_utils import get_logger

try:
    import requests
except ImportError:
    requests = None

try:
    import httpx
except ImportError:
    httpx = None

try:
    from dotenv import load_dotenv
except ImportError:
    load_dotenv = None

logger = get_logger("censys_client")

class CensysClient:
    def __init__(self, config: AppConfig, dry_run: bool = False):
        if load_dotenv:
            load_dotenv()

        self.config = config
        self.dry_run = dry_run
        
        self.api_url = config.censys.get("api_url", "https://search.censys.io/api")
        self.timeout = config.censys.get("timeout_seconds", 30)
        self.max_retries = config.censys.get("max_retries", 5)
        self.backoff_factor = config.censys.get("backoff_factor", 2.0)
        self.rate_limit_delay = 1.0 / config.censys.get("rate_limit_per_second", 5)
        
        # Load Credentials (API ID/Secret or Token) supporting legacy/v3 formats
        self.api_id = os.getenv("CENSYS_API_ID") or os.getenv("CENSYS_ORG_ID")
        self.api_secret = os.getenv("CENSYS_API_SECRET") or os.getenv("CENSYS_TOKEN")
        
        # Load from .env if not present in environment variables
        if not self.api_id or not self.api_secret:
            from pathlib import Path
            env_path = Path(".env")
            if env_path.exists():
                try:
                    with open(env_path, "r", encoding="utf-8") as f:
                        for line in f:
                            line_str = line.strip()
                            if line_str and not line_str.startswith("#") and "=" in line_str:
                                k, v = line_str.split("=", 1)
                                key = k.strip()
                                val = v.strip().strip('"').strip("'")
                                if key == "CENSYS_API_ID":
                                    self.api_id = val
                                    os.environ["CENSYS_API_ID"] = val
                                elif key == "CENSYS_ORG_ID" and not self.api_id:
                                    self.api_id = val
                                    os.environ["CENSYS_ORG_ID"] = val
                                elif key == "CENSYS_API_SECRET":
                                    self.api_secret = val
                                    os.environ["CENSYS_API_SECRET"] = val
                                elif key == "CENSYS_TOKEN" and not self.api_secret:
                                    self.api_secret = val
                                    os.environ["CENSYS_TOKEN"] = val
                except Exception:
                    pass
        
        if not self.dry_run and not self.api_secret:
            logger.warning("Censys API credentials not found in environment. Running queries will fail.")
        


    def search_hosts(self, query: str, limit: int = 100) -> Dict[str, Any]:
        """
        Executes a Censys search query using host search endpoints.
        """
        if self.dry_run:
            logger.info("Dry-run search query", query=query)
            # Return empty response for dry-run
            return {
                "code": 200,
                "status": "OK",
                "result": {
                    "query": query,
                    "hits": [],
                    "total": 0
                }
            }

        if httpx is None:
            raise RuntimeError("httpx is required for Censys API mode. Install project dependencies first.")
        from censys_platform import SDK
        from censys_platform.models import SearchQueryInputBody
        
        with SDK(
            personal_access_token=self.api_secret, 
            organization_id=self.api_id,
            client=httpx.Client(timeout=30.0)
        ) as sdk:
            res = sdk.global_data.search(
                search_query_input_body=SearchQueryInputBody(
                    query=query,
                    page_size=min(limit, 100)
                )
            )
            envelope = res.result
            result_data = envelope.result if envelope else None
            hits = (result_data.hits if result_data and hasattr(result_data, 'hits') and result_data.hits else [])
            
            raw_hits = []
            for hit in hits:
                host_dict = {}
                if hasattr(hit, 'host_v1') and hit.host_v1 and hasattr(hit.host_v1, 'resource') and hit.host_v1.resource:
                    h = hit.host_v1.resource
                    if hasattr(h, 'model_dump'):
                        host_dict = h.model_dump()
                    elif hasattr(h, 'dict'):
                        host_dict = h.dict()
                elif hasattr(hit, 'model_dump'):
                    host_dict = hit.model_dump()
                elif hasattr(hit, 'dict'):
                    host_dict = hit.dict()
                
                if host_dict:
                    raw_hits.append(host_dict)
            
            return {
                "code": 200,
                "status": "OK",
                "result": {
                    "query": query,
                    "hits": raw_hits,
                    "total": len(raw_hits)
                }
            }

    def view_host(self, ip: str, at_time: Optional[str] = None) -> Dict[str, Any]:
        """
        Retrieves Censys host view by IP. Optionally accepts at_time (historical lookup).
        """
        if self.dry_run:
            logger.info("Dry-run view host", ip=ip, at_time=at_time)
            return {
                "code": 200,
                "status": "OK",
                "result": {
                    "ip": ip,
                    "services": []
                }
            }

        if httpx is None:
            raise RuntimeError("httpx is required for Censys API mode. Install project dependencies first.")
        from censys_platform import SDK
        with SDK(
            personal_access_token=self.api_secret, 
            organization_id=self.api_id,
            client=httpx.Client(timeout=30.0)
        ) as sdk:
            res = sdk.global_data.get_host(host_id=ip, at_time=at_time)
            envelope = res.result
            result = envelope.result if envelope else None
            
            host_dict = {}
            if result:
                h = result.resource if hasattr(result, 'resource') and result.resource else result
                if hasattr(h, 'model_dump'):
                    host_dict = h.model_dump()
                elif hasattr(h, 'dict'):
                    host_dict = h.dict()
            
            return {
                "code": 200,
                "status": "OK",
                "result": host_dict
            }

        return self._request("GET", endpoint, params=params)

    def _request(self, method: str, url: str, **kwargs) -> Dict[str, Any]:
        if requests is None:
            raise RuntimeError("requests is required for Censys API mode. Install project dependencies first.")

        # Support HTTP Basic Auth (legacy Search API v2 requirement) if API ID and Secret/Token are present
        if self.api_id and self.api_secret:
            kwargs["auth"] = (self.api_id, self.api_secret)
        elif self.api_secret:
            # Fallback to Bearer auth if only token is present
            headers = kwargs.get("headers", {}).copy()
            headers["Authorization"] = f"Bearer {self.api_secret}"
            kwargs["headers"] = headers
        
        # Enforce rate-limit delay
        time.sleep(self.rate_limit_delay)

        retries = 0
        while retries < self.max_retries:
            try:
                response = requests.request(
                    method=method,
                    url=url,
                    timeout=self.timeout,
                    **kwargs
                )
                
                # Check for rate limiting (429) or server errors (5xx)
                if response.status_code == 429:
                    sleep_time = self.backoff_factor ** (retries + 1)
                    logger.warning("Censys API rate limited (429). Retrying...", sleep_seconds=sleep_time, retry=retries+1)
                    time.sleep(sleep_time)
                    retries += 1
                    continue
                    
                if response.status_code >= 500:
                    sleep_time = self.backoff_factor ** (retries + 1)
                    logger.warning("Censys API server error. Retrying...", status_code=response.status_code, sleep_seconds=sleep_time, retry=retries+1)
                    time.sleep(sleep_time)
                    retries += 1
                    continue

                response.raise_for_status()
                return response.json()

            except requests.exceptions.RequestException as e:
                sleep_time = self.backoff_factor ** (retries + 1)
                logger.error("Censys API request exception", exception=str(e), sleep_seconds=sleep_time, retry=retries+1)
                time.sleep(sleep_time)
                retries += 1

        raise Exception(f"Failed to query Censys API after {self.max_retries} attempts.")
