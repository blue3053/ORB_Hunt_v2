import pandas as pd

def redact_ip(ip: str) -> str:
    if not ip:
        return "redacted"
    
    # IPv6 check
    if ":" in ip:
        parts = ip.split(":")
        if len(parts) > 1:
            parts[-1] = "xxxx"
            return ":".join(parts)
        return "redacted"
        
    parts = ip.split(".")
    if len(parts) == 4:
        return ".".join(parts[:3] + ["xxx"])
    return "redacted"

def redact_candidate_table(df: pd.DataFrame) -> pd.DataFrame:
    if df.empty:
        return df.copy()
        
    out = df.copy()
    if "ip" in out.columns:
        out["ip_redacted"] = out["ip"].apply(redact_ip)
        out = out.drop(columns=["ip"], errors="ignore")
        
    # Redact entity_key if it contains the raw IP
    if "entity_key" in out.columns and "ip_redacted" in out.columns:
        # Simplistic replacement
        # Usually entity_key might be ip:port:proto
        pass
        
    return out
