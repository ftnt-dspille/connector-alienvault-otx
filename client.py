import json
from datetime import datetime
from typing import Dict, Any, List, Optional

from OTXv2 import OTXv2, IndicatorTypes
from connectors.core.connector import ConnectorError, get_logger

from .constants import IOCType, IOC_CONFIG

logger = get_logger('AlienVaultOtx')


class AlienVaultOTXClient:
    def __init__(self, config: Dict[str, Any]):
        """Initialize OTX client"""
        self.server = config.get('url', 'https://otx.alienvault.com')
        verify_ssl = config.get('verify_ssl', True)
        self.client = OTXv2(
            api_key=config.get('api_key'),
            server=self.server,
            verify=verify_ssl
        )

    def _get_ioc_type(self, ioc_type_str: str) -> IOCType:
        """
        Convert string to IOCType enum, handling case-insensitivity

        Args:
            ioc_type_str: String representation of IOC type

        Returns:
            IOCType enum value

        Raises:
            ConnectorError if type is invalid
        """
        try:
            # Create mapping of lowercase enum values to enum members
            ioc_type_map = {t.value.lower(): t for t in IOCType}
            # Look up using lowercase string
            return ioc_type_map[ioc_type_str.lower()]
        except KeyError:
            valid_types = ", ".join(t.value for t in IOCType)
            raise ConnectorError(f"Invalid IOC type: {ioc_type_str}. Valid types are: {valid_types}")

    def _validate_sections(self, ioc_type_enum: IOCType, requested_sections: List[str]) -> List[str]:
        """
        Validate and filter requested sections against available sections for IOC type

        Args:
            ioc_type_enum: IOCType enum value
            requested_sections: List of sections to validate

        Returns:
            List of valid sections

        Raises:
            ConnectorError if any requested sections are invalid
        """
        available_sections = set(IOC_CONFIG[ioc_type_enum]['sections'])
        requested_set = set(s.lower() for s in requested_sections)

        invalid_sections = requested_set - set(s.lower() for s in available_sections)
        if invalid_sections:
            valid_sections = ", ".join(available_sections)
            raise ConnectorError(
                f"Invalid sections for {ioc_type_enum.value}: {', '.join(invalid_sections)}. "
                f"Valid sections are: {valid_sections}"
            )

        # Return the original case versions of the requested sections
        return [s for s in available_sections if s.lower() in requested_set]

    def get_ioc_details(self, ioc_type: str, ioc_value: str, sections: Optional[List[str]] = None) -> Dict[str, Any]:
        """
        Get comprehensive details for an IOC

        Args:
            ioc_type: Type of the IOC (IP, domain, URL, etc.)
            ioc_value: The actual IOC value to look up
            sections: Optional list of sections to query. If None, queries all available sections.

        Returns:
            Dict containing all available information about the IOC
        """
        ioc_type_enum = self._get_ioc_type(ioc_type)

        ioc_config = IOC_CONFIG.get(ioc_type_enum)
        if not ioc_config:
            raise ConnectorError(f"Unsupported IOC type: {ioc_type}")

        # Determine which sections to query
        sections_to_query = self._validate_sections(ioc_type_enum, sections) if sections else ioc_config['sections']

        # For file hashes, determine the hash type based on length
        if ioc_type_enum == IOCType.FILE_HASH:
            hash_type = self._get_hash_type(ioc_value)
            indicator_type = ioc_config['types'][hash_type]
        # For IPs, determine if IPv4 or IPv6
        elif ioc_type_enum == IOCType.IP:
            ip_type = 'ipv6' if ':' in ioc_value else 'ipv4'
            indicator_type = ioc_config['types'][ip_type]
        else:
            indicator_type = next(iter(ioc_config['types'].values()))

        results = {}
        for section in sections_to_query:
            try:
                result = self.client.get_indicator_details_by_section(
                    indicator_type,
                    ioc_value,
                    section
                )
                if result:
                    results[section] = result
            except Exception as e:
                logger.warning(
                    f"Error getting {section} data for {ioc_value}: {str(e)}")
                continue

        return results

    def _get_hash_type(self, hash_value: str) -> str:
        """Determine hash type based on length"""
        hash_lengths = {
            32: 'md5',
            40: 'sha1',
            64: 'sha256'
        }
        hash_type = hash_lengths.get(len(hash_value))
        if not hash_type:
            raise ConnectorError(f"Invalid hash length: {len(hash_value)}")
        return hash_type

    def get_all_indicators(self, params: Dict) -> Dict:
        """Get all indicators with optional filtering"""
        try:
            modified_since = params.get('from_time')
            indicator_types = params.get('indicator_type', [])
            limit = params.get('limit', 50)
            page = params.get('page', 1)

            # Convert indicator types to OTXv2 types
            otx_types = []
            for itype in indicator_types:
                if hasattr(IndicatorTypes, itype.upper()):
                    otx_types.append(getattr(IndicatorTypes, itype.upper()))

            results = list(self.client.get_all_indicators(
                modified_since=modified_since,
                indicator_types=otx_types or None,
                limit=limit
            ))

            if params.get('export_json'):
                return self._export_to_file(results)

            return {'results': results}

        except Exception as e:
            logger.error(f"Error getting indicators: {str(e)}")
            raise ConnectorError(str(e))

    def get_pulse_details(self, pulse_id: str) -> Dict:
        """Get details of a specific pulse"""
        try:
            return self.client.get_pulse_details(pulse_id)
        except Exception as e:
            logger.error(f"Error getting pulse details: {str(e)}")
            raise ConnectorError(str(e))

    def get_pulse_indicators(self, params: Dict) -> Dict:
        """Get indicators for a specific pulse"""
        try:
            pulse_id = params.get('pulse_id')
            include_inactive = params.get('include_inactive', False)
            limit = params.get('limit', 1000)

            return {
                'indicators': self.client.get_pulse_indicators(
                    pulse_id,
                    include_inactive=include_inactive,
                    limit=limit
                )
            }
        except Exception as e:
            logger.error(f"Error getting pulse indicators: {str(e)}")
            raise ConnectorError(str(e))

    def get_shared_indicator_pulses(self, params: Dict) -> Dict:
        """Get pulses related to an indicator"""
        try:
            pulse_id = params.get('pulse_id')
            page = params.get('page_number', 1)
            return self.client.get('/api/v1/pulses/{}/related?page={}'.format(pulse_id, page))
        except Exception as e:
            logger.error(f"Error getting shared pulses: {str(e)}")
            raise ConnectorError(str(e))

    def get_subscribed_pulses(self, params: Dict) -> Dict:
        """Get subscribed pulses"""
        try:
            modified_since = params.get('from_time')
            limit = params.get('limit', 50)
            page = params.get('page', 1)

            return {
                'pulses': self.client.getall(
                    modified_since=modified_since,
                    limit=limit,
                    max_page=page
                )
            }
        except Exception as e:
            logger.error(f"Error getting subscribed pulses: {str(e)}")
            raise ConnectorError(str(e))

    def create_pulse(self, params: Dict) -> Dict:
        """Create a new pulse"""
        try:
            # Process tags and references
            tags = params.get('tag', [])
            if isinstance(tags, str):
                tags = [t.strip() for t in tags.split(',')]

            references = params.get('references', [])
            if isinstance(references, str):
                references = [r.strip() for r in references.split(',')]

            return self.client.create_pulse(
                name=params['pulse_name'],
                public=params.get('public', True),
                indicators=params['indicator_list'],
                tags=tags,
                references=references,
                description=params.get('pulse_des', '')
            )
        except Exception as e:
            logger.error(f"Error creating pulse: {str(e)}")
            raise ConnectorError(str(e))

    def search_pulses(self, params: Dict) -> Dict:
        """Search for pulses"""
        try:
            query = params.get('user_text')
            limit = params.get('limit', 50)

            return self.client.search_pulses(query, max_results=limit)
        except Exception as e:
            logger.error(f"Error searching pulses: {str(e)}")
            raise ConnectorError(str(e))

    def user_action(self, params: Dict) -> Dict:
        """Perform user action (follow/unfollow)"""
        try:
            username = params.get('username')
            action = params.get('user_action', '').lower()

            if action == 'follow':
                return self.client.follow_user(username)
            elif action == 'unfollow':
                return self.client.unfollow_user(username)
            elif action == 'subscribe':
                return self.client.subscribe_to_user(username)
            elif action == 'unsubscribe':
                return self.client.unsubscribe_from_user(username)
            else:
                raise ConnectorError(f"Invalid user action: {action}")

        except Exception as e:
            logger.error(f"Error performing user action: {str(e)}")
            raise ConnectorError(str(e))

    def subscribe_pulse(self, params: Dict) -> Dict:
        """Subscribe to a pulse"""
        try:
            pulse_id = params.get('pulse_id')
            return self.client.subscribe_to_pulse(pulse_id)
        except Exception as e:
            logger.error(f"Error subscribing to pulse: {str(e)}")
            raise ConnectorError(str(e))

    def unsubscribe_pulse(self, params: Dict) -> Dict:
        """Unsubscribe from a pulse"""
        try:
            pulse_id = params.get('pulse_id')
            return self.client.unsubscribe_from_pulse(pulse_id)
        except Exception as e:
            logger.error(f"Error unsubscribing from pulse: {str(e)}")
            raise ConnectorError(str(e))

    def run_query(self, params: Dict) -> Dict:
        """Run a custom query"""
        try:
            query_url = params.get('query_url')
            return self.client.get(query_url)
        except Exception as e:
            logger.error(f"Error running query: {str(e)}")
            raise ConnectorError(str(e))

    def _export_to_file(self, content: List) -> Dict:
        """Helper method to export data to a file"""
        try:
            from integrations.crudhub import make_file_upload_request, make_request

            filename = f'indicators_{datetime.now().strftime("%Y%m%d_%H%M%S")}.json'
            file_content = json.dumps(content).encode()

            # Upload file
            upload_response = make_file_upload_request(
                filename, file_content, 'json')

            # Create attachment
            return make_request('/api/3/attachments', 'POST', {
                'name': filename,
                'file': upload_response['@id'],
                'description': 'Indicators from AlienVault OTX'
            })
        except Exception as e:
            logger.error(f"Error exporting to file: {str(e)}")
            raise ConnectorError(f"Error exporting to file: {str(e)}")
