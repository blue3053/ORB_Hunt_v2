from enum import Enum

class EntityType(str, Enum):
    IP = "ip"
    IP_PORT = "ip_port"
    FQDN = "fqdn"
    REGISTERED_DOMAIN = "registered_domain"
    URL = "url"
    CERT_SHA256 = "cert_sha256"
    JARM = "jarm"
    FAVICON_HASH = "favicon_hash"
    HTTP_BANNER = "http_banner"
    PORT_PROTOCOL = "port_protocol"
    UNKNOWN = "unknown"

class PivotType(str, Enum):
    CERT_SHA256 = "cert_sha256"
    FQDN = "fqdn"
    REGISTERED_DOMAIN = "registered_domain"
    DOMAIN_PATTERN = "domain_pattern"
    JARM = "jarm"
    FAVICON_HASH = "favicon_hash"
    HTTP_TITLE = "http_title"
    HTTP_HEADER = "http_header"
    HTTP_BANNER = "http_banner"
    PORT_PROTOCOL = "port_protocol"
    CONTEXT_KEYWORD = "context_keyword"
