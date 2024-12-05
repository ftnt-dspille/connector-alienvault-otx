import json
from datetime import datetime
from typing import Dict, Any, List

from OTXv2 import OTXv2
from connectors.core.connector import ConnectorError, get_logger

from .constants import IOCType, IOC_CONFIG

logger = get_logger('AlienVaultOtx')


class AlienVaultOTXClient:
    def __init__(self, config: Dict[str, Any]):
        """Initialize OTX client"""
        self.server = config.get('url', 'https://otx.alienvault.com')
        self.api_key = config.get('api_key')
        self.verify_ssl = config.get('verify_ssl', True)
        self.otx = OTXv2(self.api_key, server=self.server, verify=self.verify_ssl)

    def get_ioc_details(self, ioc_type: str, ioc_value: str, sections: List[str] = None,
                        remove_pulse_info: bool = False) -> Dict:
        """
        Get details for an IOC

        Args:
            ioc_type: Type of IOC to query
            ioc_value: Value of the IOC
            sections: List of sections to query (optional)
            remove_pulse_info: Whether to remove pulse_info from general section (optional, default False)
        """
        try:
            ioc_type_enum = IOCType(ioc_type.lower())
            ioc_config = IOC_CONFIG[ioc_type_enum]

            # Determine sections to query
            available_sections = ioc_config['sections']
            sections_to_query = []
            if sections:
                sections_set = set(s.lower() for s in sections)
                invalid = sections_set - set(s.lower() for s in available_sections)
                if invalid:
                    raise ConnectorError(f"Invalid sections: {', '.join(invalid)}")
                sections_to_query = [s for s in available_sections if s.lower() in sections_set]
            else:
                sections_to_query = available_sections

            results = {}
            for section in sections_to_query:
                try:
                    if ioc_type_enum == IOCType.FILE_HASH:
                        hash_type = self._get_hash_type(ioc_value)
                        indicator_type = ioc_config['types'][hash_type]
                    elif ioc_type_enum == IOCType.IP:
                        ip_type = 'ipv6' if ':' in ioc_value else 'ipv4'
                        indicator_type = ioc_config['types'][ip_type]
                    else:
                        indicator_type = next(iter(ioc_config['types'].values()))

                    result = self.otx.get_indicator_details_by_section(
                        indicator_type,
                        ioc_value,
                        section
                    )

                    # Remove pulse_info from general section if requested
                    if remove_pulse_info and section == 'general' and isinstance(result, dict):
                        result['pulse_info']['pulses'] = ["truncated data"]

                    if result:
                        results[section] = result
                except Exception as e:
                    logger.warning(f"Error getting {section} data: {str(e)}")
                    continue

            return results

        except Exception as e:
            logger.error(f"Error getting IOC details: {str(e)}")
            raise ConnectorError(str(e))

    def _get_hash_type(self, hash_value: str) -> str:
        """Determine hash type based on length"""
        hash_lengths = {32: 'md5', 40: 'sha1', 64: 'sha256'}
        hash_type = hash_lengths.get(len(hash_value))
        if not hash_type:
            raise ConnectorError(f"Invalid hash length: {len(hash_value)}")
        return hash_type

    def get_all_indicators(self, modified_since=None, types=None, limit=50) -> List:
        """Get all indicators with filtering"""
        try:
            results = self.otx.get_all_indicators(
                modified_since=modified_since,
                indicator_types=types,
                limit=limit
            )
            return list(results)
        except Exception as e:
            logger.error(f"Error getting indicators: {str(e)}")
            raise ConnectorError(str(e))

    def get_pulse_details(self, pulse_id: str) -> Dict:
        """Get pulse details"""
        try:
            return self.otx.get_pulse_details(pulse_id)
        except Exception as e:
            logger.error(f"Error getting pulse details: {str(e)}")
            raise ConnectorError(str(e))

    def get_pulse_indicators(self, pulse_id: str, include_inactive=False, limit=1000) -> List:
        """Get indicators from a pulse"""
        try:
            return self.otx.get_pulse_indicators(
                pulse_id,
                include_inactive=include_inactive,
                limit=limit
            )
        except Exception as e:
            logger.error(f"Error getting pulse indicators: {str(e)}")
            raise ConnectorError(str(e))

    def get_shared_pulses(self, pulse_id: str, page: int = 1) -> Dict:
        """Get shared indicator pulses"""
        try:
            return self.otx.get(f'/api/v1/pulses/{pulse_id}/related?page={page}')
        except Exception as e:
            logger.error(f"Error getting shared pulses: {str(e)}")
            raise ConnectorError(str(e))

    def get_subscribed_pulses(self, modified_since=None, limit=50, page=1) -> List:
        """Get subscribed pulses"""
        try:
            return self.otx.getall(
                modified_since=modified_since,
                limit=limit,
                max_page=page
            )
        except Exception as e:
            logger.error(f"Error getting subscribed pulses: {str(e)}")
            raise ConnectorError(str(e))

    def create_pulse(self, name: str, indicators: List, public=True, tags=None,
                     references=None, description='') -> Dict:
        """Create a new pulse"""
        try:
            return self.otx.create_pulse(
                name=name,
                public=public,
                indicators=indicators,
                tags=tags or [],
                references=references or [],
                description=description
            )
        except Exception as e:
            logger.error(f"Error creating pulse: {str(e)}")
            raise ConnectorError(str(e))

    def search_pulses(self, query: str, limit: int = 50) -> Dict:
        """Search pulses"""
        try:
            return self.otx.search_pulses(query, max_results=limit)
        except Exception as e:
            logger.error(f"Error searching pulses: {str(e)}")
            raise ConnectorError(str(e))

    def follow_user(self, username: str) -> Dict:
        """Follow a user"""
        try:
            return self.otx.follow_user(username)
        except Exception as e:
            logger.error(f"Error following user: {str(e)}")
            raise ConnectorError(str(e))

    def unfollow_user(self, username: str) -> Dict:
        """Unfollow a user"""
        try:
            return self.otx.unfollow_user(username)
        except Exception as e:
            logger.error(f"Error unfollowing user: {str(e)}")
            raise ConnectorError(str(e))

    def subscribe_to_user(self, username: str) -> Dict:
        """Subscribe to a user"""
        try:
            return self.otx.subscribe_to_user(username)
        except Exception as e:
            logger.error(f"Error subscribing to user: {str(e)}")
            raise ConnectorError(str(e))

    def unsubscribe_from_user(self, username: str) -> Dict:
        """Unsubscribe from a user"""
        try:
            return self.otx.unsubscribe_from_user(username)
        except Exception as e:
            logger.error(f"Error unsubscribing from user: {str(e)}")
            raise ConnectorError(str(e))

    def subscribe_to_pulse(self, pulse_id: str) -> Dict:
        """Subscribe to a pulse"""
        try:
            return self.otx.subscribe_to_pulse(pulse_id)
        except Exception as e:
            logger.error(f"Error subscribing to pulse: {str(e)}")
            raise ConnectorError(str(e))

    def unsubscribe_from_pulse(self, pulse_id: str) -> Dict:
        """Unsubscribe from a pulse"""
        try:
            return self.otx.unsubscribe_from_pulse(pulse_id)
        except Exception as e:
            logger.error(f"Error unsubscribing from pulse: {str(e)}")
            raise ConnectorError(str(e))

    def get_user_me(self) -> Dict:
        """Get current user details for health check"""
        try:
            return self.otx.get('/api/v1/users/me')
        except Exception as e:
            logger.error(f"Error getting user details: {str(e)}")
            raise ConnectorError(str(e))

    def run_query(self, params: Dict) -> Dict:
        """Run a custom query"""
        try:
            query_url = params.get('query_url')
            return self.otx.get(query_url)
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
