from connectors.core.connector import ConnectorError


class AlienVaultError(ConnectorError):
    """Base exception for AlienVault connector errors"""
    pass


class InvalidInputError(AlienVaultError):
    """Exception raised for invalid input parameters"""
    pass


class APIError(AlienVaultError):
    """Exception raised for API-related errors"""
    pass
