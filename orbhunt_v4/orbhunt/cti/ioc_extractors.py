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
except ImportError:
    BeautifulSoup = None

from orbhunt.schemas.models import RawIndicator

# Regular expressions as described in Stage 2
IPV4_RE = r"\b(?:\d{1,3}\[?\.\]?){3}\d{1,3}\b"
DOMAIN_RE = r"\b(?:[a-zA-Z0-9-]{1,63}(?:\[?\.\]?|\(?\.\)?|\(?dot\)?|\.))+[a-zA-Z]{2,24}\b"
SHA256_RE = r"\b[a-fA-F0-9]{64}\b"
JARM_RE = r"\b[0-9a-fA-F]{62}\b"
IP_PORT_RE = r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3}):(?P<port>\d{1,5})/(?P<proto>tcp|udp)"

FBI_FLAX_RE = re.compile(
    r"([\w\.-]+\.w8510\.com)\s+((?:\d{1,3}\.){3}\d{1,3})\s+(\d{1,2}/\d{1,2}/\d{4})"
)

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

def extract_embedded_domains_from_notes(notes: str) -> List[str]:
    """Extract domain patterns mapped in notes."""
    if not notes:
        return []
    # Find patterns like "mapped with domain abc.w8510.com"
    patterns = [
        r"mapped with domain\s+([A-Za-z0-9.-]+)",
        r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b",
    ]
    extracted = []
    for pat in patterns:
        for match in re.findall(pat, notes):
            refanged = refang(match)
            if not is_ignored_domain(refanged) and not re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", refanged):
                extracted.append(refanged)
    return list(set(extracted))

def extract_from_source(source: Dict[str, Any], raw_dir: Path) -> List[RawIndicator]:
    source_type = source.get("source_type", "").lower()
    raw_path = raw_dir / f"{source['source_id']}.{source_type}"
    if not raw_path.exists():
        # Try alternate path matching logic (from v3)
        possible_suffixes = [".csv", ".json", ".txt", ".pdf", ".html"]
        for suffix in possible_suffixes:
            p1 = raw_dir / f"{source['source_id']}{suffix}"
            p2 = raw_dir / f"{source['source_id']}_indicators{suffix}"
            if p1.exists():
                raw_path = p1
                break
            elif p2.exists():
                raw_path = p2
                break

    if not raw_path.exists():
        raise FileNotFoundError(f"CTI source file not found for source_id={source['source_id']} at {raw_path}")

    # Load publication date
    pub_date = source.get("publication_date")
    if isinstance(pub_date, str):
        pub_date = datetime.fromisoformat(pub_date.replace("Z", "+00:00"))

    indicators = []

    if source_type == "csv":
        with open(raw_path, mode="r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                val = row.get("indicator_value") or row.get("raw_value") or row.get("ip") or row.get("domain") or ""
                context = row.get("notes") or row.get("raw_context") or ""
                if val:
                    indicators.append(RawIndicator(
                        source_id=source["source_id"],
                        source_name=source["source_name"],
                        raw_value=refang(val),
                        raw_context=context,
                        extracted_from=str(raw_path),
                        publication_date=pub_date
                    ))

    elif source_type in ("json", "misp", "stix"):
        with open(raw_path, mode="r", encoding="utf-8") as f:
            data = json.load(f)
            # Handle MISP/STIX formats
            if isinstance(data, dict) and "Event" in data:
                attributes = data["Event"].get("Attribute", [])
                for attr in attributes:
                    val = attr.get("value")
                    if val:
                        indicators.append(RawIndicator(
                            source_id=source["source_id"],
                            source_name=source["source_name"],
                            raw_value=refang(val),
                            raw_context=attr.get("comment"),
                            extracted_from=str(raw_path),
                            publication_date=pub_date
                        ))
            elif isinstance(data, list):
                for item in data:
                    val = item.get("indicator_value") or item.get("raw_value") or ""
                    if val:
                        indicators.append(RawIndicator(
                            source_id=source["source_id"],
                            source_name=source["source_name"],
                            raw_value=refang(val),
                            raw_context=item.get("notes"),
                            extracted_from=str(raw_path),
                            publication_date=pub_date
                        ))

    elif source_type == "pdf":
        reader = PdfReader(raw_path)
        text_content = []
        for page in reader.pages:
            text_content.append(page.extract_text() or "")
        text = "\n".join(text_content)
        
        # Check FBI joint advisory
        if "fbi" in source["source_id"].lower():
            matches = FBI_FLAX_RE.findall(text)
            for domain, ip_val, date_str in matches:
                # Custom context mapping domain and IP
                indicators.append(RawIndicator(
                    source_id=source["source_id"],
                    source_name=source["source_name"],
                    raw_value=domain,
                    raw_context=f"mapped with IP {ip_val}",
                    extracted_from=str(raw_path),
                    publication_date=pub_date
                ))
                indicators.append(RawIndicator(
                    source_id=source["source_id"],
                    source_name=source["source_name"],
                    raw_value=ip_val,
                    raw_context=f"mapped with domain {domain}",
                    extracted_from=str(raw_path),
                    publication_date=pub_date
                ))
        else:
            # Extract standard regex matching
            for match in re.findall(IPV4_RE, text):
                indicators.append(RawIndicator(
                    source_id=source["source_id"],
                    source_name=source["source_name"],
                    raw_value=refang(match),
                    raw_context="Extracted from PDF IP match",
                    extracted_from=str(raw_path),
                    publication_date=pub_date
                ))
            for match in re.findall(DOMAIN_RE, text):
                cleaned = refang(match)
                if not re.match(IPV4_RE, match) and not is_ignored_domain(cleaned):
                    indicators.append(RawIndicator(
                        source_id=source["source_id"],
                        source_name=source["source_name"],
                        raw_value=cleaned,
                        raw_context="Extracted from PDF Domain match",
                        extracted_from=str(raw_path),
                        publication_date=pub_date
                    ))

    elif source_type == "html":
        with open(raw_path, "r", encoding="utf-8", errors="replace") as f:
            html_content = f.read()
        if BeautifulSoup is not None:
            soup = BeautifulSoup(html_content, "html.parser")
            for element in soup(["script", "style"]):
                element.decompose()
            plain_text = soup.get_text()
        else:
            plain_text = re.sub(r"<(script|style)\b[^>]*>.*?</\1>", " ", html_content, flags=re.IGNORECASE | re.DOTALL)
            plain_text = re.sub(r"<[^>]+>", " ", plain_text)

        for match in re.findall(IPV4_RE, plain_text):
            indicators.append(RawIndicator(
                source_id=source["source_id"],
                source_name=source["source_name"],
                raw_value=refang(match),
                raw_context="Extracted from HTML IP match",
                extracted_from=str(raw_path),
                publication_date=pub_date
            ))
        for match in re.findall(DOMAIN_RE, plain_text):
            cleaned = refang(match)
            if not re.match(IPV4_RE, match) and not is_ignored_domain(cleaned):
                indicators.append(RawIndicator(
                    source_id=source["source_id"],
                    source_name=source["source_name"],
                    raw_value=cleaned,
                    raw_context="Extracted from HTML Domain match",
                    extracted_from=str(raw_path),
                    publication_date=pub_date
                ))

    elif source_type == "txt":
        # Parse KV-Botnet style plaintext list
        with open(raw_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line_str = line.strip()
                if not line_str or line_str.startswith("#") or line_str.startswith("("):
                    continue
                tokens = line_str.split()
                if not tokens:
                    continue
                cand = refang(tokens[0])
                # Check CIDR
                cidr_match = re.match(r"^(.+)/(\d{1,3})$", cand)
                if cidr_match:
                    prefix = int(cidr_match.group(2))
                    host = cidr_match.group(1)
                    if prefix in (32, 128):
                        cand = host
                indicators.append(RawIndicator(
                    source_id=source["source_id"],
                    source_name=source["source_name"],
                    raw_value=cand,
                    raw_context=f"Extracted from plaintext: {line_str}",
                    extracted_from=str(raw_path),
                    publication_date=pub_date
                ))

    return indicators
