""" Copyright start
  Copyright (C) 2008 - 2021 Fortinet Inc.
  All rights reserved.
  FORTINET CONFIDENTIAL & FORTINET PROPRIETARY SOURCE CODE
  Copyright end """

from typing import Dict, Any

from connectors.core.connector import get_logger, ConnectorError, Connector

from .client import AlienVaultOTXClient
from .operations import operations, _check_health

logger = get_logger('fortinet-alienvaultotx')


class AlienVaultOTXConnector(Connector):
    def execute(self, config: Dict[str, Any], operation: str, params: Dict[str, Any], **kwargs) -> Any:
        """
        Execute connector operations
        """
        try:
            connector_info = {
                "connector_name": self._info_json.get('name'),
                "connector_version": self._info_json.get('version')
            }

            operation_func = operations.get(operation)
            if not operation_func:
                logger.error(f'Unsupported operation: {operation}')
                raise ConnectorError(f'Unsupported operation: {operation}')

            client = AlienVaultOTXClient(config)
            return operation_func(client, params, connector_info)

        except Exception as err:
            logger.error(f'Error occurred: {str(err)}')
            raise ConnectorError(str(err))

    def check_health(self, config=None) -> bool:
        """
        Check connection health and credentials
        """
        connector_info = {
            "connector_name": self._info_json.get('name'),
            "connector_version": self._info_json.get('version')
        }
        try:
            client = AlienVaultOTXClient(config)
            return _check_health(client, connector_info)
        except Exception as err:
            logger.error(f'Error occurred: {str(err)}')
            raise ConnectorError(str(err))
