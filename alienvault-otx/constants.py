from enum import Enum

from OTXv2 import IndicatorTypes
from connectors.core.connector import get_logger

logger = get_logger('AlienVaultOtx')


class IOCType(Enum):
    """Supported IOC types for lookup"""
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    FILE_HASH = "file_hash"
    HOSTNAME = "hostname"


# Mapping IOC types to OTX indicator types and required sections
IOC_CONFIG = {
    IOCType.IP: {
        'types': {
            'ipv4': IndicatorTypes.IPv4,
            'ipv6': IndicatorTypes.IPv6
        },
        'sections': [
            "general",
            "geo",
            "reputation",
            "url_list",
            "passive_dns",
            "malware",
            "nids_list",
            "http_scans"
        ]
    },
    IOCType.DOMAIN: {
        'types': {'domain': IndicatorTypes.DOMAIN},
        'sections': [
            "general",
            "geo",
            "url_list",
            "passive_dns",
            "malware",
            "whois",
            "http_scans"
        ],
    },
    IOCType.URL: {
        'types': {'url': IndicatorTypes.URL},
        'sections': [
            "general",
            "url_list",
            "http_scans",
            "screenshot"
        ]
    },
    IOCType.FILE_HASH: {
        'types': {
            'md5': IndicatorTypes.FILE_HASH_MD5,
            'sha1': IndicatorTypes.FILE_HASH_SHA1,
            'sha256': IndicatorTypes.FILE_HASH_SHA256
        },
        'sections': ['general', 'analysis']
    },
    IOCType.HOSTNAME: {
        'types': {'hostname': IndicatorTypes.HOSTNAME},
        'sections': [
            "general",
            "geo",
            "url_list",
            "passive_dns",
            "malware",
            "whois",
            "http_scans"
        ]
    }
}
