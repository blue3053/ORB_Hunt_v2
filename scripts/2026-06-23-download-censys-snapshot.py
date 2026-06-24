import os
import sys
import argparse
from datetime import datetime
import time
import requests
from pathlib import Path

def parse_env():
    # Load credentials from .env
    env_path = Path(".env")
    env_vars = {}
    if env_path.exists():
        with open(env_path, "r", encoding="utf-8") as f:
            for line in f:
                line_str = line.strip()
                if line_str and not line_str.startswith("#") and "=" in line_str:
                    k, v = line_str.split("=", 1)
                    env_vars[k.strip()] = v.strip().strip('"').strip("'")
    return env_vars

def main():
    parser = argparse.ArgumentParser(description="Download historical Censys snapshots programmatically.")
    parser.add_argument("--date", required=True, help="Target date in YYYY-MM-DD format (e.g. 2024-01-15)")
    parser.add_argument("--dataset", default="ipv4-hosts", help="Censys dataset ID (default: ipv4-hosts)")
    parser.add_argument("--out-dir", default="data/raw/censys/snapshots", help="Directory to save downloaded files")
    
    args = parser.parse_args()
    
    env = parse_env()
    api_token = os.getenv("CENSYS_TOKEN") or env.get("CENSYS_TOKEN") or os.getenv("CENSYS_API_SECRET") or env.get("CENSYS_API_SECRET")
    org_id = os.getenv("CENSYS_API_ID") or env.get("CENSYS_API_ID") or os.getenv("CENSYS_ORG_ID") or env.get("CENSYS_ORG_ID")
    
    if not api_token or not org_id:
        print("[-] Error: CENSYS_TOKEN and CENSYS_API_ID (Org ID) must be defined in environment or .env file.")
        sys.exit(1)
        
    headers = {
        "Authorization": f"Bearer {api_token}",
        "X-Organization-ID": org_id,
        "Accept": "application/json"
    }
    
    base_url = "https://data.censys.io/api/v1"
    
    # 1. Verify access and list datasets
    print("[*] Connecting to Censys Data API...")
    try:
        r = requests.get(f"{base_url}/datasets", headers=headers)
        r.raise_for_status()
        datasets = r.json().get("datasets", [])
        dataset_ids = [d["id"] for d in datasets]
        print(f"[+] Authenticated successfully. Available datasets: {', '.join(dataset_ids)}")
        if args.dataset not in dataset_ids:
            print(f"[-] Error: Dataset '{args.dataset}' is not available to your organization.")
            sys.exit(1)
    except Exception as e:
        print(f"[-] Authentication failed: {e}")
        sys.exit(1)

    # 2. Get snapshots for the dataset
    print(f"[*] Fetching snapshots list for '{args.dataset}'...")
    try:
        r = requests.get(f"{base_url}/datasets/{args.dataset}/snapshots", headers=headers)
        r.raise_for_status()
        snapshots = r.json().get("snapshots", [])
        if not snapshots:
            print("[-] No snapshots found for this dataset.")
            sys.exit(1)
    except Exception as e:
        print(f"[-] Failed to fetch snapshots: {e}")
        sys.exit(1)

    # Find the snapshot closest to the target date
    target_dt = datetime.strptime(args.date, "%Y-%m-%d")
    closest_snap = None
    min_diff = None
    
    for snap in snapshots:
        snap_time_str = snap.get("id") or snap.get("timestamp")
        try:
            snap_dt = datetime.fromisoformat(snap_time_str.replace("Z", "+00:00")).replace(tzinfo=None)
        except ValueError:
            try:
                snap_dt = datetime.strptime(snap_time_str[:10], "%Y-%m-%d")
            except ValueError:
                continue
                
        diff = abs((snap_dt - target_dt).total_seconds())
        if min_diff is None or diff < min_diff:
            min_diff = diff
            closest_snap = snap
            
    if not closest_snap:
        print("[-] Error: Could not find any matching snapshots.")
        sys.exit(1)
        
    snap_id = closest_snap["id"]
    print(f"[+] Found closest snapshot: '{snap_id}' (Target: {args.date})")
    
    # 3. Retrieve file list (with retry on 202)
    files_url = f"{base_url}/datasets/{args.dataset}/snapshots/{snap_id}/files"
    print(f"[*] Requesting download file links for snapshot '{snap_id}'...")
    
    data_files = []
    max_attempts = 12
    for attempt in range(max_attempts):
        r = requests.get(files_url, headers=headers)
        if r.status_code == 202:
            print(f"[~] Snapshot files are being prepared by Censys. Retrying in 10s... ({attempt + 1}/{max_attempts})")
            time.sleep(10)
        elif r.status_code == 200:
            data_files = r.json().get("files", [])
            break
        else:
            r.raise_for_status()
            
    if not data_files:
        print("[-] Error: Failed to retrieve file URLs (request timed out or returned empty).")
        sys.exit(1)
        
    print(f"[+] Found {len(data_files)} files in snapshot.")
    
    # 4. Download files
    out_path = Path(args.out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    
    for idx, f_info in enumerate(data_files, start=1):
        dl_url = f_info["download_url"]
        f_name = f_info.get("name") or f_info.get("filename") or f"{snap_id}_part_{idx}.jsonl"
        f_name = Path(f_name).name
        
        target_file = out_path / f_name
        print(f"[*] Downloading file {idx}/{len(data_files)}: {f_name}...")
        
        try:
            with requests.get(dl_url, stream=True) as file_stream:
                file_stream.raise_for_status()
                with open(target_file, "wb") as f_out:
                    for chunk in file_stream.iter_content(chunk_size=1024 * 1024):
                        if chunk:
                            f_out.write(chunk)
            print(f"[+] Saved to {target_file}")
        except Exception as e:
            print(f"[-] Failed to download {f_name}: {e}")
            
    print("[+] Snapshot download complete!")

if __name__ == "__main__":
    main()
