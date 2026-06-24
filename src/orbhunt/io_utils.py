import os
import json
import hashlib
from pathlib import Path
from typing import Union, List, Dict, Any, Generator
import pandas as pd

def calculate_file_hash(filepath: Union[str, Path]) -> str:
    path = Path(filepath)
    if not path.exists() or path.is_dir():
        return ""
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ""

def write_jsonl(records: List[Dict[str, Any]], filepath: Union[str, Path]):
    path = Path(filepath)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")

def read_jsonl_stream(filepath: Union[str, Path]) -> Generator[Dict[str, Any], None, None]:
    path = Path(filepath)
    if not path.exists():
        return
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    yield json.loads(line)
                except Exception:
                    continue

def read_jsonl_chunked(filepath: Union[str, Path], chunk_size: int = 1000) -> Generator[List[Dict[str, Any]], None, None]:
    chunk = []
    for record in read_jsonl_stream(filepath):
        chunk.append(record)
        if len(chunk) >= chunk_size:
            yield chunk
            chunk = []
    if chunk:
        yield chunk

def save_normalized_table(df: pd.DataFrame, base_path: Union[str, Path]):
    path = Path(base_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    
    # Save CSV
    csv_path = path.with_suffix(".csv")
    df.to_csv(csv_path, index=False)
    
    # Save Parquet
    parquet_path = path.with_suffix(".parquet")
    try:
        df.to_parquet(parquet_path, index=False, engine="pyarrow")
    except Exception as e:
        # Fallback if pyarrow fails/not available
        pass
