""" Copyright start
  Copyright (C) 2008 - 2021 Fortinet Inc.
  All rights reserved.
  FORTINET CONFIDENTIAL & FORTINET PROPRIETARY SOURCE CODE
  Copyright end """
import re
from ipaddress import ip_address, IPv4Address, IPv6Address
from typing import Dict, Any, List
from typing import Tuple, Optional

from connectors.core.connector import get_logger, ConnectorError

from .client import AlienVaultOTXClient
from .constants import IOCType

logger = get_logger('AlienVaultOtx')


def parse_csv_field(field_value: Any) -> List[str]:
    """Parse comma-separated string field into list"""
    if isinstance(field_value, str):
        return [item.strip() for item in field_value.split(',') if item.strip()]
    return field_value or []


def detect_ioc_type(value: str) -> Tuple[Optional[IOCType], Optional[str]]:
    """
    Detect IOC type from input value

    Args:
        value: String value to analyze

    Returns:
        Tuple of (IOCType enum, subtype string) or (None, None) if type cannot be determined
    """
    value = value.strip()

    # URL detection
    url_pattern = r'^(https?:\/\/)?([\da-z\.-]+)\.([a-z\.]{2,6})([\/\w \.-]*)*\/?$'
    if re.match(url_pattern, value, re.I) or value.startswith(('http://', 'https://', 'ftp://')):
        return IOCType.URL, 'url'

    # IP address detection
    try:
        ip = ip_address(value)
        if isinstance(ip, IPv4Address):
            return IOCType.IP, 'ipv4'
        elif isinstance(ip, IPv6Address):
            return IOCType.IP, 'ipv6'
    except ValueError:
        pass

    # File hash detection
    hash_patterns = {
        'md5': r'^[a-fA-F0-9]{32}$',
        'sha1': r'^[a-fA-F0-9]{40}$',
        'sha256': r'^[a-fA-F0-9]{64}$'
    }

    for hash_type, pattern in hash_patterns.items():
        if re.match(pattern, value):
            return IOCType.FILE_HASH, hash_type

    # Domain/Hostname detection
    domain_pattern = r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
    if re.match(domain_pattern, value):
        # If it has more than 2 levels, treat as hostname
        if value.count('.') > 1:
            return IOCType.HOSTNAME, 'hostname'
        return IOCType.DOMAIN, 'domain'

    return None, None


# Modified lookup_ioc function
def lookup_ioc(client: AlienVaultOTXClient, params: Dict) -> Dict:
    """Look up IOC details with automatic type detection"""
    ioc_value = params['ioc_value']
    sections = parse_csv_field(params.get('sections'))

    detected_type, _ = detect_ioc_type(ioc_value)
    if not detected_type:
        raise ConnectorError(f"Could not determine IOC type for value: {ioc_value}")
    ioc_type = detected_type

    return client.get_ioc_details(
        ioc_type.value,
        ioc_value,
        sections,
        params.get('remove_pulse_info', True)
    )


def get_all_indicators(client: AlienVaultOTXClient, params: Dict) -> Dict:
    """Get all indicators with optional filtering"""
    return {
        'results': client.get_all_indicators(
            modified_since=params.get('from_time'),
            types=params.get('indicator_type'),
            limit=int(params.get('limit', 50))
        )
    }


def get_pulse_details(client: AlienVaultOTXClient, params: Dict) -> Dict:
    """Get details of a specific pulse"""
    return client.get_pulse_details(params['pulse_id'])


def get_pulse_indicators(client: AlienVaultOTXClient, params: Dict) -> Dict:
    """Get indicators from a specific pulse"""
    return {
        'indicators': client.get_pulse_indicators(
            params['pulse_id'],
            include_inactive=params.get('include_inactive', False),
            limit=params.get('limit', 1000)
        )
    }


def get_shared_indicator_pulses(client: AlienVaultOTXClient, params: Dict) -> Dict:
    """Get pulses related to an indicator"""
    return client.get_shared_pulses(
        params['pulse_id'],
        page=params.get('page_number', 1)
    )


def get_subscribed_pulses(client: AlienVaultOTXClient, params: Dict) -> Dict:
    """Get subscribed pulses"""
    return {
        'pulses': client.get_subscribed_pulses(
            modified_since=params.get('from_time'),
            limit=params.get('limit', 50),
            page=params.get('page', 1)
        )
    }


def create_pulse(client: AlienVaultOTXClient, params: Dict) -> Dict:
    """Create a new pulse"""
    return client.create_pulse(
        name=params['pulse_name'],
        indicators=params['indicator_list'],
        public=params.get('public', True),
        tags=parse_csv_field(params.get('tag')),
        references=parse_csv_field(params.get('references')),
        description=params.get('pulse_des', '')
    )


def search_pulses(client: AlienVaultOTXClient, params: Dict) -> Dict:
    """Search for pulses"""
    return client.search_pulses(
        query=params['user_text'],
        limit=int(params.get('limit', 50))
    )


def user_action(client: AlienVaultOTXClient, params: Dict) -> Dict:
    """Perform user action (follow/unfollow/subscribe/unsubscribe)"""

    action = params['user_action'].lower()
    username = params['username']

    action_map = {
        'follow': client.follow_user,
        'unfollow': client.unfollow_user,
        'subscribe': client.subscribe_to_user,
        'unsubscribe': client.unsubscribe_from_user
    }

    if action not in action_map:
        raise ConnectorError(f"Invalid user action: {action}")

    return action_map[action](username)


def subscribe_pulse(client: AlienVaultOTXClient, params: Dict) -> Dict:
    """Subscribe to a pulse"""
    return client.subscribe_to_pulse(params['pulse_id'])


def unsubscribe_pulse(client: AlienVaultOTXClient, params: Dict) -> Dict:
    """Unsubscribe from a pulse"""
    return client.unsubscribe_from_pulse(params['pulse_id'])


def _check_health(client: AlienVaultOTXClient) -> bool:
    """Health check operation"""
    response = client.get_user_me()
    return bool(response.get('username'))


# Operations mapping
operations = {
    'lookup_ioc': lookup_ioc,
    'get_all_indicators': get_all_indicators,
    'get_pulse_details': get_pulse_details,
    'get_pulse_indicators': get_pulse_indicators,
    'get_shared_indicator_pulses': get_shared_indicator_pulses,
    'get_subscribed_pulses': get_subscribed_pulses,
    'create_pulse': create_pulse,
    'search_pulses': search_pulses,
    'user_action': user_action,
    'subscribe_pulse': subscribe_pulse,
    'unsubscribe_pulse': unsubscribe_pulse
}
