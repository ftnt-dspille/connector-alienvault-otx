# FortiSOAR AlienVault-OTX connector

AlienVault Open Threat Exchange (OTX) is a global threat intelligence sharing platform. This connector enables searching and managing threat intelligence including IOCs, pulses, and indicators.

- Name `alienvault-otx`, version 1.0.3
- Publisher: Fortinet
- Category: Threat Intelligence

## Configuration

| Field | Title | Type | Required |
|---|---|---|---|
| `url` | Server Address | text | yes |
| `api_key` | API Key | password | yes |
| `verify_ssl` | Verify SSL | checkbox | no |

## Operations (12)

| Operation | Title | What it does |
|---|---|---|
| `lookup_ioc` | Lookup IOC | Look up details about an Indicator of Compromise (IOC) |
| `get_all_indicators` | Get All Indicators | Retrieve all indicators with optional filtering |
| `get_pulse_details` | Get Pulse Details | Retrieve detailed information about a specific pulse |
| `get_pulse_indicators` | Get Pulse Indicators | Retrieve all indicators associated with a specific pulse |
| `get_shared_indicator_pulses` | Get Related Pulses | Retrieve pulses that share indicators with a specified pulse |
| `get_subscribed_pulses` | Get Subscribed Pulses | Retrieve all pulses the user is subscribed to |
| `create_pulse` | Create Pulse | Create a new pulse containing IOCs and threat data |
| `search_pulses` | Search Pulses | Search for pulses by keyword |
| `user_action` | User Actions | Perform actions related to users (follow/unfollow/subscribe/unsubscribe) |
| `subscribe_pulse` | Subscribe to Pulse | Subscribe to a specific pulse |
| `unsubscribe_pulse` | Unsubscribe from Pulse | Unsubscribe from a specific pulse |
| `run_query` | Run Query | Execute a custom API query |

## Installation

Package the `alienvault-otx` directory as a `.tgz` whose single top-level
directory is named `alienvault-otx` (matching `info.json`), and import it through
**Content Hub > Manage > Import**.

## More in this repo

- [`alienvault-otx/release_notes.md`](alienvault-otx/release_notes.md)
- `alienvault-otx/playbooks/`: sample playbooks shipped with the connector
