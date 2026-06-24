import csv
import json
import re
import ipaddress
from pathlib import Path
from typing import List, Dict, Any, Tuple, Optional
from datetime import datetime, timezone

from pypdf import PdfReader

try:
    from bs4 import BeautifulSoup
except ImportError:  # pragma: no cover - exercised only in minimal runtimes
    BeautifulSoup = None

DOMAIN_PATTERN = re.compile(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")

# HTML/PDF에서 IOC 추출을 위한 범용 정규식 정의 (defanged 대응)
IP_RE = re.compile(
    r"\b\d{1,3}(?:\[?\.\]?|\(?\.\)?)\d{1,3}(?:\[?\.\]?|\(?\.\)?)\d{1,3}(?:\[?\.\]?|\(?\.\)?)\d{1,3}\b"
)
HASH_RE = re.compile(
    r"\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{32}\b"
)
DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9-]{1,63}(?:\[?\.\]?|\(?\.\)?|\(?dot\)?|\.))+[a-zA-Z]{2,24}\b"
)

# FBI Joint Advisory 특화 매칭 (Appendix A Table 4)
FBI_FLAX_RE = re.compile(
    r"([\w\.-]+\.w8510\.com)\s+((?:\d{1,3}\.){3}\d{1,3})\s+(\d{1,2}/\d{1,2}/\d{4})"
)

# Sekoia 등 HTML 파싱 시 제외할 무시 도메인 목록
IGNORED_DOMAINS = {
    "sekoia.io", "blog.sekoia.io", "twitter.com", "linkedin.com", "github.com",
    "schema.org", "w3.org", "google.com", "gravatar.com", "wordpress.org",
    "cve.mitre.org", "nvd.nist.gov", "sec.report", "shodan.io", "censys.io",
    "virustotal.com"
}

def is_ignored_domain(domain: str) -> bool:
    dom = domain.lower()
    if dom in IGNORED_DOMAINS:
        return True
    for ignored in IGNORED_DOMAINS:
        if dom.endswith("." + ignored):
            return True
    return False

# refang 로직 추가 (defanged IOC를 canonical 형태로 복원)
LITERAL_REPLACEMENTS = (
    ("[.]", "."), ("(.)", "."), ("{.}", "."), ("[:]", ":"),
    ("[://]", "://"), ("(://)", "://"),
)
CI_PATTERNS = (
    (re.compile(r"\[dot\]", re.IGNORECASE), "."),
    (re.compile(r"\(dot\)", re.IGNORECASE), "."),
    (re.compile(r"\{dot\}", re.IGNORECASE), "."),
    (re.compile(r"\bhxxps\b", re.IGNORECASE), "https"),
    (re.compile(r"\bhxxp\b", re.IGNORECASE), "http"),
    (re.compile(r"\bfxp\b", re.IGNORECASE), "ftp"),
)

def refang(value: str) -> str:
    result = value.strip()
    for needle, replacement in LITERAL_REPLACEMENTS:
        result = result.replace(needle, replacement)
    for pattern, replacement in CI_PATTERNS:
        result = pattern.sub(replacement, result)
    return result

def extract_indicator_details(value: str, default_proto: Optional[str] = "tcp") -> Tuple[str, str, Optional[int], Optional[str]]:
    """
    Given a raw indicator value, extract (indicator_type, clean_value, port, protocol).
    Supports IPv4, IPv6, bracketed IPv6:port, IP:port, domains, JARMs, and Certs.
    """
    val = str(value).strip()
    if not val:
        return "unknown", "", None, None

    # Check for JARM prefix
    if val.startswith("jarm:"):
        return "jarm", val.split(":")[-1].strip(), None, None

    # Check for Cert prefix
    if val.startswith("cert_sha256:"):
        return "cert_fingerprint_sha256", val.split(":")[-1].strip(), None, None

    # Check for IP:Port structure
    if ":" in val:
        # 1. Bracketed IPv6 with port (e.g. [2001:db8::1]:443/tcp)
        if val.startswith("[") and "]" in val:
            bracket_idx = val.find("]")
            ip_part = val[1:bracket_idx]
            port_part = val[bracket_idx+1:].strip(":")
            proto_val = default_proto
            if "/" in port_part:
                port_parts = port_part.split("/")
                port_part = port_parts[0].strip()
                proto_val = port_parts[1].strip().lower()
            if port_part.isdigit():
                try:
                    ipaddress.ip_address(ip_part)
                    return "ip:port", ip_part, int(port_part), proto_val
                except ValueError:
                    pass
        else:
            # 2. Simple IPv4:port (e.g. 198.51.100.42:443/tcp)
            parts = val.split(":")
            if len(parts) == 2:
                ip_candidate = parts[0].strip()
                rest = parts[1].strip()
                port_val = rest
                proto_val = default_proto
                if "/" in rest:
                    rest_parts = rest.split("/")
                    port_val = rest_parts[0].strip()
                    proto_val = rest_parts[1].strip().lower()
                if port_val.isdigit():
                    try:
                        ip_obj = ipaddress.ip_address(ip_candidate)
                        if ip_obj.version == 4:
                            return "ip:port", ip_candidate, int(port_val), proto_val
                    except ValueError:
                        pass

    # 3. Standalone IP (IPv4 or IPv6)
    try:
        ipaddress.ip_address(val)
        return "ip", val, None, default_proto
    except ValueError:
        pass

    # 4. Domain
    if DOMAIN_PATTERN.match(val):
        return "domain", val, None, None

    return "unknown", val, None, None

def extract_iocs_from_file(path: str, source_metadata: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Extracts raw indicator dicts from CSV, JSON, MISP, TXT lists, PDF, or HTML.
    """
    file_path = Path(path)
    if not file_path.exists():
        return []

    source_type = str(source_metadata.get("source_type", "")).strip().lower()
    records = []

    suffix = file_path.suffix.lower()
    if suffix == ".csv" or (not suffix and source_type == "csv"):
        with open(file_path, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                records.append(dict(row))

    elif suffix == ".json" or (suffix not in (".csv", ".json") and source_type in ("json", "misp", "stix")):
        with open(file_path, "r", encoding="utf-8") as f:
            try:
                data = json.load(f)
                if isinstance(data, dict) and "Event" in data:
                    attributes = data["Event"].get("Attribute", [])
                    for attr in attributes:
                        records.append({
                            "indicator_value": attr.get("value"),
                            "indicator_type": attr.get("type"),
                            "notes": attr.get("comment"),
                            "first_seen": attr.get("timestamp"),
                            "last_seen": attr.get("timestamp")
                        })
                elif isinstance(data, list):
                    records.extend(data)
                elif isinstance(data, dict):
                    if data.get("type") == "bundle" and "objects" in data:
                        for obj in data["objects"]:
                            if obj.get("type") == "indicator":
                                records.append({
                                    "indicator_value": obj.get("pattern"),
                                    "first_seen": obj.get("valid_from"),
                                    "notes": obj.get("description")
                                })
                    else:
                        records.append(data)
            except Exception:
                pass

    elif suffix == ".pdf" or source_type == "pdf":
        try:
            reader = PdfReader(file_path)
            text_content = []
            for page in reader.pages:
                text_content.append(page.extract_text() or "")
            text = "\n".join(text_content)
            
            src_id = str(source_metadata.get("source_id", "")).lower()
            if "fbi" in src_id:
                # FBI Joint Advisory 특화 파싱
                matches = FBI_FLAX_RE.findall(text)
                for domain, ip_val, date_str in matches:
                    try:
                        # FBI의 날짜(M/D/YYYY)를 파싱하여 UTC isoformat 문자열로 변환
                        dt = datetime.strptime(date_str, "%m/%d/%Y").replace(tzinfo=timezone.utc).isoformat()
                    except ValueError:
                        dt = None
                    records.append({
                        "indicator_value": domain,
                        "first_seen": dt,
                        "last_seen": dt,
                        "notes": f"Extracted from FBI PDF: mapped with IP {ip_val}"
                    })
                    records.append({
                        "indicator_value": ip_val,
                        "first_seen": dt,
                        "last_seen": dt,
                        "notes": f"Extracted from FBI PDF: mapped with domain {domain}"
                    })
            else:
                # 일반 PDF 파싱
                for match in IP_RE.findall(text):
                    cleaned = refang(match)
                    records.append({
                        "indicator_value": cleaned,
                        "notes": "Extracted from PDF IP match"
                    })
                for match in DOMAIN_RE.findall(text):
                    cleaned = refang(match)
                    if not IP_RE.match(match) and not is_ignored_domain(cleaned):
                        records.append({
                            "indicator_value": cleaned,
                            "notes": "Extracted from PDF Domain match"
                        })
        except Exception:
            pass

    elif suffix in (".html", ".htm") or source_type == "html":
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                html_content = f.read()
            if BeautifulSoup is not None:
                soup = BeautifulSoup(html_content, "html.parser")
                # script, style 제거
                for element in soup(["script", "style"]):
                    element.decompose()
                plain_text = soup.get_text()
            else:
                plain_text = re.sub(
                    r"<(script|style)\b[^>]*>.*?</\1>",
                    " ",
                    html_content,
                    flags=re.IGNORECASE | re.DOTALL,
                )
                plain_text = re.sub(r"<[^>]+>", " ", plain_text)
            
            # IP, Hash, Domain 스캔
            for match in IP_RE.findall(plain_text):
                cleaned = refang(match)
                records.append({
                    "indicator_value": cleaned,
                    "notes": "Extracted from HTML IP match"
                })
            for match in HASH_RE.findall(plain_text):
                records.append({
                    "indicator_value": match,
                    "notes": "Extracted from HTML Hash match"
                })
            for match in DOMAIN_RE.findall(plain_text):
                cleaned = refang(match)
                if not IP_RE.match(match) and not HASH_RE.match(match) and not is_ignored_domain(cleaned):
                    records.append({
                        "indicator_value": cleaned,
                        "notes": "Extracted from HTML Domain match"
                    })
        except Exception:
            pass

    else:
        # Generic parser for plaintext CTI IOC dumps (e.g. KV-Botnet, Raptor Train)
        SEPARATOR_RE = re.compile(r"^[-=*_]{3,}$")
        ISO_DATE_RE = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b")
        MONTH_MAP = {
            "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
            "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12, "sept": 9
        }
        
        def harvest_dates(line_str: str) -> Tuple[Optional[str], Optional[str]]:
            # YYYY-MM-DD
            found = []
            for y, m, d in ISO_DATE_RE.findall(line_str):
                try:
                    found.append(datetime(int(y), int(m), int(d), tzinfo=timezone.utc))
                except ValueError:
                    continue
            if found:
                return min(found).isoformat(), max(found).isoformat()
            
            # English formats
            years = [int(y) for y in re.findall(r"\b(20\d{2})\b", line_str)]
            if not years:
                return None, None
            
            month_pattern = r"\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.?"
            month_regex = re.compile(month_pattern, re.IGNORECASE)
            
            date_matches = []
            for m_match in month_regex.finditer(line_str):
                month_str = m_match.group(1).lower()[:3]
                month_idx = MONTH_MAP.get(month_str, 1)
                
                after_month = line_str[m_match.end():m_match.end()+6]
                day_match = re.search(r"\b(\d{1,2})\b", after_month)
                day = int(day_match.group(1)) if day_match else 1
                
                match_idx = len(date_matches)
                year = years[0] if len(years) == 1 else (years[match_idx] if match_idx < len(years) else years[-1])
                try:
                    date_matches.append(datetime(year, month_idx, day, tzinfo=timezone.utc))
                except ValueError:
                    continue
            if not date_matches:
                return None, None
            return min(date_matches).isoformat(), max(date_matches).isoformat()

        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line_str = line.strip()
                if not line_str or SEPARATOR_RE.match(line_str) or line_str.startswith("("):
                    continue
                tokens = line_str.split()
                if not tokens:
                    continue
                
                # Take first token as candidate
                cand = refang(tokens[0])
                
                # Check CIDR
                cidr_match = re.match(r"^(.+)/(\d{1,3})$", cand)
                if cidr_match:
                    prefix = int(cidr_match.group(2))
                    host = cidr_match.group(1)
                    if prefix in (32, 128):
                        cand = host
                
                # Parse details
                ind_type, clean_val, port, protocol = extract_indicator_details(cand)
                if ind_type == "unknown":
                    continue
                
                first_seen, last_seen = harvest_dates(line_str)
                records.append({
                    "indicator_value": clean_val,
                    "first_seen": first_seen,
                    "last_seen": last_seen,
                    "notes": f"Extracted from plaintext: {line_str}"
                })

    return records
