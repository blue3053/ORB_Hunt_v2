import os
from typing import Optional, List, Set, Dict

try:
    import yaml
except ImportError:
    yaml = None

# Default fallback keywords if YAML load fails or doesn't exist
DEFAULT_BANNER_KEYWORDS = {
    "router": ["router", "netgear", "linksys", "mikrotik", "d-link", "tp-link", "asus", "openwrt", "broadcom"],
    "firewall": ["firewall", "pfsense", "iptables", "firewalld", "checkpoint", "palo alto", "fortigate"],
    "vpn": ["openvpn", "ipsec", "strongswan", "wireguard", "fortigate", "fortinet", "sophos", "sonicwall", "pulse secure"],
    "dvr": ["dvr", "dahua"],
    "nvr": ["nvr", "hikvision"],
    "nas": ["nas", "synology", "qnap"],
    "webcam": ["webcam"],
    "ip_camera": ["camera", "ip camera"],
    "proxy": ["squid", "tinyproxy", "dante", "3proxy"],
    "socks": ["socks", "socks5", "socks4", "shadowsocks"],
    "embedded_http": ["busybox", "embedded", "micro-httpd", "goahead", "rompager", "realtek"],
    "upnp": ["upnp", "miniupnp"],
    "telnet": ["telnet"],
    "ssh_management": ["dropbear", "openssh"]
}

def load_banner_keywords() -> Dict[str, List[str]]:
    paths = ["configs/banner_keywords.yaml", "../configs/banner_keywords.yaml"]
    for p_str in paths:
        if os.path.exists(p_str):
            if yaml is None:
                return DEFAULT_BANNER_KEYWORDS
            try:
                with open(p_str, "r", encoding="utf-8") as f:
                    cfg = yaml.safe_load(f)
                    if cfg and "banner_keywords" in cfg:
                        return cfg["banner_keywords"]
            except Exception:
                pass
    return DEFAULT_BANNER_KEYWORDS

KEYWORDS = load_banner_keywords()

def check_has_router_banner(banner: Optional[str], title: Optional[str]) -> bool:
    text = f"{(banner or '')} {(title or '')}".lower()
    kws = KEYWORDS.get("router", []) + KEYWORDS.get("firewall", [])
    return any(kw in text for kw in kws)

def check_has_vpn_banner(banner: Optional[str], title: Optional[str]) -> bool:
    text = f"{(banner or '')} {(title or '')}".lower()
    kws = KEYWORDS.get("vpn", [])
    return any(kw in text for kw in kws)

def check_has_iot_banner(banner: Optional[str], title: Optional[str]) -> bool:
    text = f"{(banner or '')} {(title or '')}".lower()
    kws = KEYWORDS.get("dvr", []) + KEYWORDS.get("nvr", []) + KEYWORDS.get("nas", []) + KEYWORDS.get("webcam", []) + KEYWORDS.get("ip_camera", [])
    return any(kw in text for kw in kws)

def check_has_proxy_banner(banner: Optional[str], service: Optional[str]) -> bool:
    text = f"{(banner or '')} {(service or '')}".lower()
    kws = KEYWORDS.get("proxy", []) + KEYWORDS.get("socks", [])
    return any(kw in text for kw in kws) or service in ["socks", "http-proxy"]

def check_has_eol_device_hint(banner: Optional[str], title: Optional[str]) -> bool:
    text = f"{(banner or '')} {(title or '')}".lower()
    kws = KEYWORDS.get("embedded_http", []) + KEYWORDS.get("upnp", []) + KEYWORDS.get("telnet", []) + KEYWORDS.get("ssh_management", [])
    # Add generic eol keywords
    eol_kws = ["eol", "end of life", "unsupported", "deprecated", "old version", "vulnerable"]
    return any(kw in text for kw in kws + eol_kws)

def calculate_banner_similarity(banner: Optional[str], positive_banners: List[str]) -> float:
    """
    Calculates the maximum Jaccard similarity of token sets between this banner
    and the positive set banners.
    """
    if not banner or not positive_banners:
        return 0.0
        
    def get_tokens(text: str) -> Set[str]:
        return {w.strip(":,;()[]{}").lower() for w in text.split() if len(w) > 3}

    curr_tokens = get_tokens(banner)
    if not curr_tokens:
        return 0.0

    max_sim = 0.0
    for pos_b in positive_banners:
        pos_tokens = get_tokens(pos_b)
        if not pos_tokens:
            continue
        intersection = curr_tokens.intersection(pos_tokens)
        union = curr_tokens.union(pos_tokens)
        sim = len(intersection) / len(union)
        if sim > max_sim:
            max_sim = sim
            
    return max_sim
