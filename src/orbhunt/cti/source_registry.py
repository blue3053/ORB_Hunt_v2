import csv
from pathlib import Path
from typing import List, Dict, Any

def load_source_registry(path: str) -> List[Dict[str, Any]]:
    """
    Reads the source metadata from the positive sources registry CSV file.
    Returns a list of dictionaries, one for each source.
    """
    registry_path = Path(path)
    if not registry_path.exists():
        raise FileNotFoundError(f"Source registry CSV file not found: {path}")

    sources = []
    with open(registry_path, mode="r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            # Clean keys and values
            clean_row = {str(k).strip(): (str(v).strip() if v is not None else "") for k, v in row.items()}
            if clean_row.get("source_id") in ("", "source_id"):
                continue
            # Convert confidence_default to float if present
            if "confidence_default" in clean_row:
                try:
                    clean_row["confidence_default"] = float(clean_row["confidence_default"])
                except ValueError:
                    clean_row["confidence_default"] = 1.0
            sources.append(clean_row)
            
    return sources

class SourceRegistry:
    def __init__(self, registry_path: str):
        self.sources_list = load_source_registry(registry_path)
        self.sources_dict = {s["source_id"]: s for s in self.sources_list}

    def get_source(self, source_id: str) -> Dict[str, Any]:
        return self.sources_dict.get(source_id, {})

    def list_sources(self) -> List[Dict[str, Any]]:
        return self.sources_list
