import json
import hashlib
from pathlib import Path
from typing import List, Dict, Any, Optional

class QueryCache:
    def __init__(self, cache_dir: str = "data/interim/censys_cache"):
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)

    def _get_path(self, query_hash: str) -> Path:
        return self.cache_dir / f"{query_hash}.json"

    def get(self, query_hash: str) -> Optional[List[Dict[str, Any]]]:
        p = self._get_path(query_hash)
        if p.exists():
            try:
                with open(p, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                return None
        return None

    def set(self, query_hash: str, response: List[Dict[str, Any]]) -> None:
        p = self._get_path(query_hash)
        try:
            with open(p, "w", encoding="utf-8") as f:
                json.dump(response, f, indent=2, ensure_ascii=False)
        except Exception:
            pass
            
    @staticmethod
    def compute_hash(query: str) -> str:
        return hashlib.md5(query.encode("utf-8")).hexdigest()
