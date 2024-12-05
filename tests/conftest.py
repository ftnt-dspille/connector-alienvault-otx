import os
from pathlib import Path

import pytest
from client import AlienVaultOTXClient
from dotenv import load_dotenv


def get_client_config() -> dict:
    """Create client config from environment variables"""
    load_dotenv()

    config = {
        'url': os.getenv('OTX_SERVER_URL', 'https://otx.alienvault.com'),
        'api_key': os.getenv('OTX_API_KEY'),
        'verify_ssl': os.getenv('OTX_VERIFY_SSL', 'True').lower() == 'true'
    }

    if not config['api_key']:
        raise ValueError("OTX_API_KEY not found in environment")

    return config


def pytest_configure():
    """Load test environment on pytest startup"""
    env_path = Path(__file__).parent / '.env'
    if env_path.exists():
        load_dotenv(env_path)
    else:
        pytest.exit(f"Test environment file not found at {env_path}")


@pytest.fixture(scope="session")
def client():
    """Create OTXClient instance for testing"""
    config = get_client_config()
    return AlienVaultOTXClient(config)


@pytest.fixture(scope="session")
def test_output_dir():
    """Create and manage test output directory"""
    output_dir = Path("test_outputs")
    output_dir.mkdir(exist_ok=True)
    return output_dir
