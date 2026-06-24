import os
import time
from typing import List, Dict, Any, Optional
from orbhunt.logging_utils import get_logger

try:
    import httpx
except ImportError:
    httpx = None

logger = get_logger("censys_client_v4")

class CensysClient:
    def __init__(self, api_id: Optional[str] = None, api_secret: Optional[str] = None, base_url: str = "https://search.censys.io/api"):
        self.api_id = api_id or os.getenv("CENSYS_API_ID")
        self.api_secret = api_secret or os.getenv("CENSYS_API_SECRET")
        self.base_url = base_url
        self.rate_limit_delay = 0.2  # 5 requests per second default
        
        if not self.api_id or not self.api_secret:
            # Fallback to load from .env file if path exists
            from pathlib import Path
            env_path = Path(".env")
            if env_path.exists():
                try:
                    with open(env_path, "r", encoding="utf-8") as f:
                        for line in f:
                            l = line.strip()
                            if l and not l.startswith("#") and "=" in l:
                                k, v = l.split("=", 1)
                                if k.strip() == "CENSYS_API_ID":
                                    self.api_id = v.strip().strip("'").strip('"')
                                elif k.strip() == "CENSYS_API_SECRET":
                                    self.api_secret = v.strip().strip("'").strip('"')
                except Exception:
                    pass

    def search(self, query: str, fields: Optional[List[str]] = None, page_size: int = 100) -> List[Dict[str, Any]]:
        """
        Search Censys for matching hosts. Returns list of parsed dictionaries.
        """
        # If API key is missing or we are in dry-run, we will return dummy/simulated results for testing
        if not self.api_id or not self.api_secret:
            logger.warning("Censys API credentials missing. Returning empty mock list.", query=query)
            return []

        if httpx is None:
            raise RuntimeError("httpx is required for Censys API mode.")

        from censys_platform import SDK
        from censys_platform.models import SearchQueryInputBody

        logger.info("Executing Censys search", query=query)
        time.sleep(self.rate_limit_delay)

        with SDK(
            personal_access_token=self.api_secret, 
            organization_id=self.api_id,
            client=httpx.Client(timeout=30.0)
        ) as sdk:
            try:
                res = sdk.global_data.search(
                    search_query_input_body=SearchQueryInputBody(
                        query=query,
                        page_size=page_size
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
                return raw_hits
            except Exception as e:
                logger.error("Censys API search failed", query=query, error=str(e))
                return []
