# Project context

Version 1.0.1. Origin: Netops-Tools/Netbrain/Netbrain_Lookup_2.6.4.py, blob 2f6b8320426c5eff8f451ee63f94846cedcaa458.
Python 3.10+, Windows/VS Code, Rich and Textual. One shared engine, CLI entrypoint and interactive terminal UI. One-IP direct IPv4/MAC (dotted-lower default), optional switch partition fallback and global IP scan. Preserve original diagnostic mode, CSV schema and logs. No network configuration changes.

Known constraints: cached NetBrain data, domain/permissions scope, 20,000 offset limit, no universal guarantee of coverage, distinct direct matches exported; fallback is not exhaustive, no Excel or saved connection profiles. Test live with R12.3 before production. CI includes synthetic unit tests and TUI mount test.

1.0.1: optional output (screen only by default), rounded UI, Authentication ID field and alternate secure getpass capture. HTTP 401 root cause not confirmed against real server.

1.0.2: shared persistent YAML config, explicit CLI override, local editor and TUI save. Config is local and allowlisted; no credentials beyond optional username/auth ID; no password or token.

1.0.3: hostname/FQDN lookup, managed wildcard, opt-in local DNS, pre-authenticated full TUI, --view blocks with fixed CLI results table. Classic remains default. Live validation pending.

1.0.4: CLI is Rich only; Textual is exclusive to no-argument interactive mode, explicit --interactive, and --demo. Legacy view settings are normalized to classic. No changes to search or authentication engine behavior.
