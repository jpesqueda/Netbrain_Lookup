# Netbrain Lookup 1.0.4

Read-only NetBrain endpoint location by IPv4, MAC, hostname or FQDN. Standalone migration of Netops-Tools 2.6.4 RC4. One shared engine supports a traditional CLI and a Textual terminal UI (TUI).

## Installation and usage

```powershell
py -m pip install -e .
Netbrain_Lookup --version
Netbrain_Lookup --help
Netbrain_Lookup --demo
Netbrain_Lookup
Netbrain_Lookup -ho 192.0.2.10 -u USERNAME
Netbrain_Lookup -hf examples/hosts.txt -u USERNAME -o Report.csv
Netbrain_Lookup -hf examples/hosts.txt --interactive
```

After publishing, install with `py -m pip install netbrain-lookup`. The command aliases are Netbrain_Lookup and netbrain-lookup.

Use the VS Code integrated terminal or Windows Terminal. No arguments authenticates in the normal terminal before opening a TUI with target input, advanced options, a progress indicator, collapsible summary, filterable results and row details. --demo opens synthetic results without network access or writing reports. The CLI accepts the legacy flags including -ho/--host, -hf/--host-file and --oneip-info.

## Search and output

Fast skips secondary MAC partition verification; Standard uses it for primary MAC misses; Deep additionally enables optional global IP scanning. Direct lookup workers default to 5 (1-20), with auto MAC notation using one worker and partition fallback remaining sequential. The inventory is cached in NetBrain; FOUND does not prove live connectivity. NOT FOUND is scoped to successful queries and their coverage. Direct distinct observations are preserved; match_count and match_index describe returned matches, not all possible observations. Fallback can stop when all missing MACs are resolved.

CSV and diagnostic LOG are generated when -o is supplied, with optional --raw-json PATH. Reports may contain sensitive infrastructure data. Do not share them without sanitization. Use --ca-file for a corporate CA; --insecure disables certificate verification and is not recommended. For automation use --non-interactive with explicit connection and target arguments, NETBRAIN_PASSWORD injected by a secret manager, and explicit domain selection if needed. Without -o, no CSV or automatic log is created; --log and --raw-json can be used independently. Existing outputs are protected unless --overwrite is supplied. For interactive mode, select the tenant/domain during terminal authentication before opening Textual.

## Development

```powershell
py -m unittest discover -s tests
py -m pip install build twine
py -m build
py -m twine check dist/*
```

See README_ES.md (Spanish), PROJECT_CONTEXT.md, CHANGELOG.md and PUBLISHING.md. All examples are synthetic. Live verification is required before production. No Excel output or persistent profiles in this release.

## 1.0.1

`Netbrain_Lookup -ho 192.0.2.10 -u USERNAME` displays results only / solo muestra resultados. `-o Report.csv` saves CSV and LOG / guarda CSV y LOG. `--log Debug.log` saves only diagnostics / solo diagnóstico. `--interactive --prompt-password` reads the password with getpass before opening the interface, for troubleshooting HTTP 401; it does not guarantee authentication. The TUI supports Authentication ID and optional password visibility. No credentials are written to reports intentionally. Do not share sensitive runtime data.

## Persistent configuration (1.0.2)

Run these once, then enter your own HTTPS URL and optional username/tenant/domain:

```powershell
Netbrain_Lookup --init-config
Netbrain_Lookup --edit-config
Netbrain_Lookup --show-config
```

Default file: `~/.netbrain_lookup/config.yaml` (Windows: `%USERPROFILE%\.netbrain_lookup\config.yaml`).
See `examples/config.example.yaml`. All fields are optional. Passwords/tokens are rejected.
`--config FILE` uses a separate file instead of the default. `--no-config` skips it.
Explicit CLI flags override YAML, including `--secure` to re-enable TLS validation and
`--standard` to override a saved fast/deep mode. Missing settings use built-in defaults
or normal prompts. The TUI loads the same file; **Save configuration** explicitly replaces
its non-secret settings. Demo mode ignores local config and cannot save it.
Never commit your personal configuration.

```powershell
Netbrain_Lookup -ho 192.0.2.10
Netbrain_Lookup -hf hosts.txt -o Report.csv
Netbrain_Lookup --config lab.yaml -hf hosts.txt
Netbrain_Lookup
```

## Hostname lookup and interface modes

`Netbrain_Lookup -ho LAB-SW-01`, `-ho server.example.local`, mixed TXT files, `--wildcard` (managed inventory only) and optional `--resolve-dns`. Exact CMDB then One-IP DNS; no guarantee of a complete DNS index. New CSV fields include management IP/interface, software version, discovery and update time. Since 1.0.4 the CLI always uses Rich, with a static nine-column results table and automatic exit. Textual runs only when explicitly selected with --interactive, when launched without arguments, or in --demo. Legacy --view blocks and view: blocks settings are accepted for compatibility but treated as classic; they never open a TUI. Collapsible sections and interactive filtering remain in the TUI. No arguments authenticates in the normal terminal before opening the existing full TUI; reuse session until exit, then logout. Initial TUI login happens before per-run report logging. No live validation yet.
