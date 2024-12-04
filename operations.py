""" Copyright start
  Copyright (C) 2008 - 2021 Fortinet Inc.
  All rights reserved.
  FORTINET CONFIDENTIAL & FORTINET PROPRIETARY SOURCE CODE
  Copyright end """

import json
from datetime import datetime
from typing import Dict

from connectors.core.connector import get_logger, ConnectorError

logger = get_logger('AlienVaultOtx')


def lookup_ioc(client, params, **kwargs):
    """Unified IOC lookup operation"""
    try:
        ioc_type = params.get('ioc_type')
        ioc_value = params.get('ioc_value')
        sections = params.get('sections', [])  # Optional list of sections

        if not ioc_type or not ioc_value:
            raise ConnectorError("Both IOC type and value are required")

        # Convert comma-separated string to list if needed
        if isinstance(sections, str):
            sections = [s.strip() for s in sections.split(',') if s.strip()]

        return client.get_ioc_details(ioc_type, ioc_value, sections or None)
    except Exception as e:
        logger.error(f"Error looking up IOC: {str(e)}")
        raise ConnectorError(str(e))


def get_all_indicators(client, params, **kwargs):
    """Get all indicators with optional filtering"""
    try:
        modified_since = params.get('from_time')
        indicator_types = params.get('indicator_type', [])
        limit = params.get('limit', 50)
        page = params.get('page', 1)

        results = list(client.client.get_all_indicators(
            modified_since=modified_since,
            indicator_types=indicator_types or None,
            limit=limit
        ))

        if params.get('export_json'):
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            return _export_to_file(
                f'indicators_{timestamp}.json',
                json.dumps(results),
                'Indicators from AlienVault OTX'
            )

        return {'results': results}
    except Exception as e:
        logger.error(f"Error getting indicators: {str(e)}")
        raise ConnectorError(str(e))


def get_pulse_details(client, params, **kwargs):
    """Get details of a specific pulse"""
    try:
        pulse_id = params.get('pulse_id')
        if not pulse_id:
            raise ConnectorError("Pulse ID is required")

        return client.client.get_pulse_details(pulse_id)
    except Exception as e:
        logger.error(f"Error getting pulse details: {str(e)}")
        raise ConnectorError(str(e))


def get_pulse_indicators(client, params, **kwargs):
    """Get indicators for a specific pulse"""
    try:
        pulse_id = params.get('pulse_id')
        if not pulse_id:
            raise ConnectorError("Pulse ID is required")

        include_inactive = params.get('include_inactive', False)
        limit = params.get('limit', 1000)

        return {
            'indicators': client.client.get_pulse_indicators(
                pulse_id,
                include_inactive=include_inactive,
                limit=limit
            )
        }
    except Exception as e:
        logger.error(f"Error getting pulse indicators: {str(e)}")
        raise ConnectorError(str(e))


def get_shared_indicator_pulses(client, params, **kwargs):
    """Get pulses related to an indicator"""
    try:
        pulse_id = params.get('pulse_id')
        if not pulse_id:
            raise ConnectorError("Pulse ID is required")

        page = params.get('page_number', 1)
        return client.client.get(f'/api/v1/pulses/{pulse_id}/related?page={page}')
    except Exception as e:
        logger.error(f"Error getting shared pulses: {str(e)}")
        raise ConnectorError(str(e))


def get_subscribed_pulses(client, params, **kwargs):
    """Get subscribed pulses"""
    try:
        modified_since = params.get('from_time')
        limit = params.get('limit', 50)
        page = params.get('page', 1)

        return {
            'pulses': client.client.getall(
                modified_since=modified_since,
                limit=limit,
                max_page=page
            )
        }
    except Exception as e:
        logger.error(f"Error getting subscribed pulses: {str(e)}")
        raise ConnectorError(str(e))


def create_pulse(client, params, **kwargs):
    """Create a new pulse"""
    try:
        required_fields = ['pulse_name', 'indicator_list']
        for field in required_fields:
            if not params.get(field):
                raise ConnectorError(f"Missing required field: {field}")

        # Process tags and references
        tags = params.get('tag', [])
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(',')]

        references = params.get('references', [])
        if isinstance(references, str):
            references = [r.strip() for r in references.split(',')]

        return client.client.create_pulse(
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


def search_pulses(client, params, **kwargs):
    """Search for pulses"""
    try:
        if not params.get('user_text'):
            raise ConnectorError("Search query is required")

        limit = params.get('limit', 50)
        return client.client.search_pulses(params['user_text'], max_results=limit)
    except Exception as e:
        logger.error(f"Error searching pulses: {str(e)}")
        raise ConnectorError(str(e))


def user_action(client, params, **kwargs):
    """Perform user action (follow/unfollow/subscribe/unsubscribe)"""
    try:
        username = params.get('username')
        if not username:
            raise ConnectorError("Username is required")

        action = params.get('user_action', '').lower()

        action_map = {
            'follow': client.client.follow_user,
            'unfollow': client.client.unfollow_user,
            'subscribe': client.client.subscribe_to_user,
            'unsubscribe': client.client.unsubscribe_from_user
        }

        if action not in action_map:
            raise ConnectorError(f"Invalid user action: {action}")

        return action_map[action](username)
    except Exception as e:
        logger.error(f"Error performing user action: {str(e)}")
        raise ConnectorError(str(e))


def subscribe_pulse(client, params, **kwargs):
    """Subscribe to a pulse"""
    try:
        pulse_id = params.get('pulse_id')
        if not pulse_id:
            raise ConnectorError("Pulse ID is required")

        return client.client.subscribe_to_pulse(pulse_id)
    except Exception as e:
        logger.error(f"Error subscribing to pulse: {str(e)}")
        raise ConnectorError(str(e))


def unsubscribe_pulse(client, params, **kwargs):
    """Unsubscribe from a pulse"""
    try:
        pulse_id = params.get('pulse_id')
        if not pulse_id:
            raise ConnectorError("Pulse ID is required")

        return client.client.unsubscribe_from_pulse(pulse_id)
    except Exception as e:
        logger.error(f"Error unsubscribing from pulse: {str(e)}")
        raise ConnectorError(str(e))


def run_query(client, params, **kwargs):
    """Run a custom query"""
    try:
        query_url = params.get('query_url')
        if not query_url:
            raise ConnectorError("Query URL is required")

        return client.client.get(query_url)
    except Exception as e:
        logger.error(f"Error running query: {str(e)}")
        raise ConnectorError(str(e))


def _export_to_file(filename: str, content: str, description: str) -> Dict:
    """Helper function to export data to a file"""
    try:
        from integrations.crudhub import make_file_upload_request, make_request

        # Upload file
        upload_response = make_file_upload_request(
            filename, content.encode(), 'json')

        # Create attachment
        return make_request('/api/3/attachments', 'POST', {
            'name': filename,
            'file': upload_response['@id'],
            'description': description
        })
    except Exception as e:
        logger.error(f"Error exporting to file: {str(e)}")
        raise ConnectorError(f"Error exporting to file: {str(e)}")


def _check_health(client, connector_info):
    """Health check operation"""
    try:
        response = client.client.get('/api/v1/users/me')
        if response.get('username'):
            return True
        return False
    except Exception as e:
        logger.error(f"Health check failed: {str(e)}")
        raise ConnectorError(str(e))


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
    'unsubscribe_pulse': unsubscribe_pulse,
    'run_query': run_query
}
