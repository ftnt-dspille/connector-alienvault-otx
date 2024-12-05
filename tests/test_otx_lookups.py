# tests/test_otx_lookups.py
# run tests with pytest -v alienvault_otx/tests/test_otx_lookups.py

import json
import os
from datetime import datetime
from typing import Dict, List

import pytest
from client import AlienVaultOTXClient
from constants import IOCType, IOC_CONFIG


class TestOTXLookups:
    @pytest.fixture
    def output_dir(self):
        """Create and cleanup test output directory"""
        test_dir = os.path.join("test_outputs", "ioc_lookups")
        os.makedirs(test_dir, exist_ok=True)
        yield test_dir
        # Uncomment below to cleanup after tests
        # import shutil
        # shutil.rmtree(test_dir)

    @pytest.fixture
    def test_values(self) -> Dict[str, List[str]]:
        """Test IOC values for each type"""
        return {
            'ip': [
                '8.8.8.8',  # Google DNS
                '1.1.1.1',  # Cloudflare DNS
                '2606:4700:4700::1111'  # Cloudflare IPv6
            ],
            'domain': [
                'google.com',
                'microsoft.com',
                'github.com'
            ],
            'hostname': [
                'www.google.com',
                'api.github.com',
                'login.microsoft.com'
            ],
            'url': [
                'https://www.google.com/search',
                'https://github.com/trending',
                'https://www.microsoft.com/downloads'
            ],
            'file_hash': [
                # Common test file hash (empty file)
                'd41d8cd98f00b204e9800998ecf8427e',  # MD5
                'da39a3ee5e6b4b0d3255bfef95601890afd80709',  # SHA1
                'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'  # SHA256
            ]
        }

    def test_comprehensive_ioc_lookup(self, client: AlienVaultOTXClient, output_dir: str,
                                      test_values: Dict[str, List[str]]):
        """Test comprehensive IOC lookups across all types and values"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base_dir = os.path.join(output_dir, f"comprehensive_lookup_{timestamp}")
        os.makedirs(base_dir, exist_ok=True)

        all_results = {}
        lookup_stats = {
            'total': 0,
            'successful': 0,
            'failed': 0,
            'by_type': {}
        }

        # Test each IOC type
        for ioc_type, values in test_values.items():
            type_dir = os.path.join(base_dir, ioc_type)
            os.makedirs(type_dir, exist_ok=True)

            type_results = {}
            type_stats = {'total': 0, 'successful': 0, 'failed': 0}

            # Test each value for this type
            for value in values:
                type_stats['total'] += 1
                lookup_stats['total'] += 1

                try:
                    # Get available sections for this IOC type
                    ioc_type_enum = IOCType(ioc_type)
                    available_sections = IOC_CONFIG[ioc_type_enum]['sections']

                    # Perform lookup
                    lookup_result = client.get_ioc_details(ioc_type, value, available_sections)

                    # Verify and save results
                    assert lookup_result is not None, f"Lookup returned None for {value}"
                    assert isinstance(lookup_result, dict), f"Expected dict result for {value}"

                    type_results[value] = lookup_result
                    type_stats['successful'] += 1
                    lookup_stats['successful'] += 1

                    # Save individual result
                    value_file = os.path.join(
                        type_dir,
                        f"{value.replace(':', '_').replace('/', '_')}_{timestamp}.json"
                    )
                    with open(value_file, 'w') as f:
                        json.dump({
                            'ioc_type': ioc_type,
                            'ioc_value': value,
                            'lookup_time': timestamp,
                            'results': lookup_result
                        }, f, indent=2)

                    # Verify sections
                    for section in available_sections:
                        if section in lookup_result:
                            assert isinstance(lookup_result[section], (dict, list)), \
                                f"Invalid section data type for {section} in {value}"

                except Exception as e:
                    type_stats['failed'] += 1
                    lookup_stats['failed'] += 1
                    pytest.fail(f"Error looking up {value} as {ioc_type}: {str(e)}")

            # Save type summary
            if type_results:
                all_results[ioc_type] = type_results
                lookup_stats['by_type'][ioc_type] = type_stats

                type_summary = os.path.join(type_dir, f"{ioc_type}_summary_{timestamp}.json")
                with open(type_summary, 'w') as f:
                    json.dump({
                        'ioc_type': ioc_type,
                        'lookup_time': timestamp,
                        'statistics': type_stats,
                        'successful_lookups': list(type_results.keys()),
                        'results': type_results
                    }, f, indent=2)

        # Save overall summary
        summary_file = os.path.join(base_dir, f"comprehensive_summary_{timestamp}.json")
        summary = {
            'lookup_time': timestamp,
            'statistics': lookup_stats,
            'successful_lookups': {
                ioc_type: list(results.keys())
                for ioc_type, results in all_results.items()
            },
            'results': all_results
        }

        with open(summary_file, 'w') as f:
            json.dump(summary, f, indent=2)

        # Verify overall results
        assert lookup_stats['successful'] > 0, "No successful lookups"
        assert lookup_stats['failed'] < lookup_stats['total'], "Too many failed lookups"

        return all_results

    def test_individual_lookups(self, client: AlienVaultOTXClient, test_values: Dict[str, List[str]]):
        """Test individual IOC lookups for specific types"""
        for ioc_type, values in test_values.items():
            for value in values:
                result = client.get_ioc_details(ioc_type, value)
                assert result is not None, f"Lookup failed for {value} ({ioc_type})"
                assert isinstance(result, dict), f"Invalid result type for {value}"

    def test_invalid_ioc_values(self, client: AlienVaultOTXClient):
        """Test handling of invalid IOC values"""
        invalid_tests = [
            ('ip', '999.999.999.999'),
            ('domain', 'not@a.domain'),
            ('url', 'not-a-url'),
            ('file_hash', 'not-a-hash'),
        ]

        for ioc_type, invalid_value in invalid_tests:
            with pytest.raises(Exception):
                client.get_ioc_details(ioc_type, invalid_value)
