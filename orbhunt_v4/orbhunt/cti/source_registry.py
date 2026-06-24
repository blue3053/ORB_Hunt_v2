import csv
import pandas as pd
from pathlib import Path
from typing import List, Dict, Any

def load_source_registry(path: str) -> pd.DataFrame:
    """Validate and load CTI source registry."""
    df = pd.read_csv(path)
    return validate_source_registry(df)

def validate_source_registry(df: pd.DataFrame) -> pd.DataFrame:
    """Check required fields, dates, duplicate source_id."""
    required_cols = ["source_id", "source_name", "publisher", "publication_date", "source_type", "raw_path"]
    for col in required_cols:
        if col not in df.columns:
            raise ValueError(f"Missing required column in source registry: {col}")

    # Check duplicate source_id
    if df["source_id"].duplicated().any():
        dupes = df[df["source_id"].duplicated()]["source_id"].tolist()
        raise ValueError(f"Duplicate source_ids found in registry: {dupes}")

    # Ensure publication_date format (YYYY-MM-DD or parseable)
    # We will convert it to datetime
    df["publication_date"] = pd.to_datetime(df["publication_date"])
    
    return df
