# Changelog

## 1.0.4
- Restrict Textual to interactive mode and offline demo.
- Restore static Rich output and automatic exit for all CLI lookups.
- Accept legacy view flags and YAML settings as classic without opening Textual.
- Add CLI dispatch regression tests; retain interactive UI features.

## 1.0.3
- Hostname/FQDN, mixed input, managed wildcard and opt-in DNS correlation.
- Pre-authenticate full TUI using CLI connection path and reuse session.
- Hybrid CLI collapsible surrounding sections; unchanged result table.
- Additional device attributes and regression tests.


## 1.0.2
- Local YAML configuration with default and custom file support.
- Configuration creation, editing and effective settings display in CLI.
- Shared TUI settings and explicit save; no passwords or tokens stored.
- CLI precedence, --secure override and config validation tests.


## 1.0.1
- Output is optional; without -o no CSV or automatic log is generated.
- Explicit --log and --raw-json remain independently available.
- Rounded Textual layout, visible TLS setting, optional Authentication ID, password visibility toggle.
- --interactive --prompt-password captures credentials via getpass without routing them through the Textual input widget.
- Authentication HTTP status and credential-source metadata; no password/token values in diagnostics.
- Regression tests for optional output and authentication UI.

## 1.0.0
- Standalone packaging of the 2.6.4 RC4 development engine.
- CLI and Textual interactive mode, collapsible summary, filterable results and row details.
- Configurable direct lookup workers, fast/standard/deep flags, CA bundle and non-interactive mode.
- Serialized session renewal, thread-local request errors, no renewal during logout.
- Input/output collision protection, atomic CSV and basic spreadsheet formula protection.
- Domain selection required; OneIPList shape validation; final error status corrected.
- Bilingual usage docs, CI, manual TestPyPI and PyPI workflows.
- Distinct direct observations, per-target summary counts and exact IPv4 matching.
