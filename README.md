# LDAP Assistant MCP

<!-- mcp-name: io.github.droideck/ldap-assistant-mcp -->

[![Version](https://img.shields.io/badge/version-0.6.0-blue.svg)](https://github.com/droideck/ldap-assistant-mcp/blob/main/CHANGELOG.md)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://github.com/droideck/ldap-assistant-mcp/blob/main/LICENSE)

> **Beta** — read-only 389 Directory Server diagnostics, suitable for evaluation and internal troubleshooting. Tool schemas, output formats, and configuration fields may still change before 1.0.0.

**LDAP Assistant MCP turns your AI assistant into a 389 Directory Server support engineer.** Point it at live servers, stopped instances, or an SOS report from a customer case, and ask:

- *"What's wrong with my directory servers?"*
- *"Summarize this SOS report before I open the case."*
- *"Replication looks broken between these servers — why?"*

It answers with prioritized findings (severity, impact, remediation) from 50 read-only diagnostic tools built on [lib389](https://pypi.org/project/lib389/), the official 389 DS administration library. **Privacy mode is on by default**: DNs, hostnames, and IPs are redacted before anything reaches the LLM.

**Supported provider: 389 Directory Server.** (OpenLDAP provider code exists experimentally behind an opt-in flag, with no privacy guarantees, and is not part of the support contract — see [Environment Variables](#environment-variable-reference).)

## Install

### Prerequisites

- Linux (primary) or macOS. Windows is not supported natively (python-ldap has no official Windows wheels) — use WSL2 (see the [install playbook](https://github.com/droideck/ldap-assistant-mcp/blob/main/docs/playbooks/install-troubleshooting.md#windows-and-wsl2))
- Python 3.11+ (CI tests 3.11, 3.12 and 3.13)
- [`uv`](https://docs.astral.sh/uv/) package manager
- MCP client (Claude Desktop, Claude Code, Cursor, Gemini CLI, etc.)
- System development libraries (needed to build `python-ldap`):

  **Fedora / RHEL / CentOS:**
  ```bash
  sudo dnf install python3-devel openldap-devel cyrus-sasl-devel openssl-devel gcc
  ```

  **Ubuntu / Debian:**
  ```bash
  sudo apt install python3-dev libldap2-dev libsasl2-dev libssl-dev gcc
  ```

  **macOS (Homebrew):**
  ```bash
  brew install openldap
  export LDFLAGS="-L$(brew --prefix openldap)/lib"
  export CPPFLAGS="-I$(brew --prefix openldap)/include"
  ```

Anything failing during install? → [Installation troubleshooting playbook](https://github.com/droideck/ldap-assistant-mcp/blob/main/docs/playbooks/install-troubleshooting.md)

### From PyPI (recommended)

No clone needed — your MCP client runs the published package via `uvx`. Skip ahead to [Configure your servers](#configure-your-servers), then use this client configuration (Claude Desktop: `~/Library/Application Support/Claude/claude_desktop_config.json` on macOS):

```json
{
  "mcpServers": {
    "ldap-assistant-mcp": {
      "command": "uvx",
      "args": ["ldap-assistant-mcp"],
      "env": {
        "LDAP_SERVERS_CONFIG": "/absolute/path/to/servers.json"
      }
    }
  }
}
```

Use an **absolute path** for `LDAP_SERVERS_CONFIG` — relative paths resolve against the MCP client's working directory, which is usually not where you think.

### From source (development)

```bash
git clone https://github.com/droideck/ldap-assistant-mcp.git
cd ldap-assistant-mcp
uv venv && source .venv/bin/activate
uv pip install -e .[dev]

# Register with your MCP client via FastMCP:
fastmcp install claude-desktop fastmcp.json   # or: fastmcp install claude-code fastmcp.json
```

Then set `LDAP_SERVERS_CONFIG` in the generated client entry as above. See the [Development Guide](https://github.com/droideck/ldap-assistant-mcp/blob/main/docs/DEVELOPMENT.md) for test containers and architecture.

## Configure your servers

**Upgrading from 0.5.x.** Run `ldap-assistant-mcp --check-config` against your inventory before restarting your client. Unknown keys, invalid booleans, empty inventories, and conflicting URL settings now fail validation. Use LDAPS for a remote password bind. For a local 389 DS socket, set `is_local`, `use_ldapi`, and `serverid` and omit the URL. Restrict an inventory containing an inline password to its owner (`chmod 600`) or use secret indirection. Multi-source clients should discover aliases with `list_servers` and pass the intended targets explicitly. See the [0.6.0 migration notes](https://github.com/droideck/ldap-assistant-mcp/blob/main/CHANGELOG.md#migration-notes).

Create a `servers.json` with your LDAP server(s). **Note:** the `name` field is never redacted in privacy mode — it is passed as-is to AI agents so they can reference servers across tool calls. Do not put hostnames, IPs, or other private information in server names.

```json
{
  "servers": [
    {
      "name": "local-ds",
      "ldap_url": "ldap://localhost:389",
      "base_dn": "dc=example,dc=com",
      "bind_dn": "cn=Directory Manager",
      "bind_password": "your-password",
      "provider_type": "389ds",
      "is_local": true,
      "serverid": "localhost"
    },
    {
      "name": "remote-ds",
      "ldap_url": "ldap://ldap.example.com:389",
      "base_dn": "dc=example,dc=com",
      "bind_dn": "cn=Directory Manager",
      "bind_password": "your-password",
      "provider_type": "389ds"
    },
    {
      "name": "stopped-ds",
      "ldap_url": "ldap://localhost:389",
      "base_dn": "dc=example,dc=com",
      "bind_dn": "cn=Directory Manager",
      "bind_password": "unused-in-offline-mode",
      "provider_type": "389ds",
      "is_local": true,
      "serverid": "localhost",
      "is_offline": true
    },
    {
      "name": "sos-report",
      "provider_type": "389ds",
      "is_archive": true,
      "archive_path": "/path/to/sosreport-host-2025/",
      "instance_name": "slapd-instance"
    }
  ]
}
```

**Note:** `serverid` is the instance name *without* the `slapd-` prefix (e.g. `localhost` for the instance `slapd-localhost`).

### The four server modes

| Mode | Config | What you get |
|------|--------|--------------|
| **Remote** | `ldap_url` only | Health, replication, performance, config, and entry tools over LDAP. No log/disk/cert access |
| **Local** | + `is_local: true`, `serverid` | Everything above **plus** log analysis, disk monitoring, certificate checks, process metrics |
| **Offline** | + `is_offline: true` | A stopped local instance, analyzed via dse.ldif and log files — no LDAP connection. For post-mortems and instances that won't start |
| **Archive** | `is_archive: true`, `archive_path` | An SOS report or config/log extract from **any** machine (tarball or directory, auto-detected layout). No LDAP, no local instance required |

Tools that need a live connection tell you so — the error names the tools that *do* work in that server's mode, so the investigation continues instead of dead-ending.

Remote `ldaps://` connections verify certificates by default (`"tls_verify": true`, or `LDAP_TLS_VERIFY` for environment-based config). Local instances connecting over loopback retain lib389's certificate policy. Local file access does not exempt a non-loopback endpoint from transport checks. Use `"tls_verify": false` only in isolated labs.

After editing the client config or `servers.json`, restart your MCP client, then verify: ask *"Which LDAP servers are configured?"*

## Privacy mode

By default, **privacy mode is enabled** — sensitive data (DNs, hostnames, IPs, user details) is redacted from tool outputs. Tools that expose individual entries (`get_user_details`, `ldap_search`) are disabled; list tools return counts only. Diagnostic metrics (counts, ratios, percentages) remain visible.

Configuration tools and resources omit recognized credential fields in every mode, including stored password hashes and replication bind credentials. Comparisons exclude those fields from differences and counts. In default privacy mode, the client can see which ordinary settings exist or differ, but their values are masked. In exposed mode, ordinary values such as the directory service account and multi-valued descriptions become visible.

To enable exposed mode in **trusted environments only**:

```json
{
  "env": {
    "LDAP_MCP_EXPOSE_SENSITIVE_DATA": "true"
  }
}
```

**Important:** Only enable this with local models, private cloud LLM instances, or when working with test/sample data. Avoid enabling with public LLMs when connected to production directories — your directory information could be included in their training data or logs.

When privacy mode is enabled (default):
- Hostnames, DNs, IP addresses, and suffixes are anonymized
- Configuration values are redacted
- Sensitive tools are disabled
- Diagnostic metrics (counts, ratios, percentages) remain visible
- Server names (the `name` field in `servers.json`) are **never** redacted — they are user-chosen labels that must remain stable across tool calls. Do not put hostnames, IPs, or other private information in server names.

### Data handling

- **Local metrics are opt-in.** Collection is disabled by default. When enabled,
  content-free activity records and optional feedback stay in an explicitly
  configured local JSONL file. Nothing is uploaded. See [Metrics](https://github.com/droideck/ldap-assistant-mcp/blob/main/docs/METRICS.md).
- **Everything runs locally.** Directory data is read from your LDAP servers, local instances, or archive files and returned only to your MCP client — which forwards tool results to whatever LLM you have configured. Privacy mode (on by default) redacts sensitive values before they leave the server process.
- **Credentials** stay in your local `servers.json` / environment variables; they are never included in tool output and tool errors are sanitized.

## First questions to ask

| You want | Ask / use | Behind it |
|----------|-----------|-----------|
| A health overview of everything | *"What's wrong with my directory servers?"* | `first_look` |
| An SOS report summarized | *"Analyze the sos-report archive"* or the `archive_investigation` prompt | `analyze_archive` → [archive playbook](https://github.com/droideck/ldap-assistant-mcp/blob/main/docs/playbooks/archive-sos.md) |
| To know which tool fits a goal | the `tool_navigator` prompt | tool map for a stated goal |
| Guided replication triage | the `diagnose_replication` prompt | replication tool sequence |
| Guided performance triage | the `performance_investigation` prompt | performance tool sequence |
| A morning ops review | the `daily_health_check` prompt | health + monitoring sweep |

**Playbooks** (symptom → tools → what they can't know → how to verify by hand):

- [Summarize an SOS report before opening the case](https://github.com/droideck/ldap-assistant-mcp/blob/main/docs/playbooks/archive-sos.md)
- [Count slow searches in an archive from the command line](https://github.com/droideck/ldap-assistant-mcp/blob/main/docs/playbooks/archive-sos.md#investigate-slow-searches-from-the-command-line)
- [Run the one-tool archive profile with Goose](https://github.com/droideck/ldap-assistant-mcp/blob/main/docs/playbooks/archive-sos.md#investigate-slow-searches-with-goose)
- [Installation troubleshooting](https://github.com/droideck/ldap-assistant-mcp/blob/main/docs/playbooks/install-troubleshooting.md)

## Tools by group

50 read-only tools — full reference with parameters in [TOOLS.md](https://github.com/droideck/ldap-assistant-mcp/blob/main/src/ldap_assistant_mcp/dirsrv_mcp/TOOLS.md).

| Group | Tools | Highlights |
|-------|-------|-----------|
| Health | `first_look`, `run_healthcheck`, `list_healthchecks`, `server_health` | Multi-server overview; full `dsctl healthcheck` equivalent |
| Replication | `get_replication_status`, `get_replication_topology`, `check_replication_lag`, `list_replication_conflicts`, `get_agreement_status` | RUV, supplier update status, topology and conflicts. Consumer lag remains unknown |
| Performance | `get_performance_summary`, cache/connection/operation/thread/resource statistics | Bottleneck detection and tuning recommendations |
| Indexes | `list_indexes`, `analyze_index_configuration`, `find_unindexed_searches` | Access-log-driven unindexed search hunting |
| Configuration | `get_server_configuration`, `compare_server_configurations`, `list_plugins`, `get_backend_configuration` | Live **and** offline (dse.ldif) paths |
| Logs | `analyze_access_log` / `analyze_error_log` / `analyze_audit_log` (stats, privacy-safe), `parse_*_log` (full entries, requires sensitive-data mode) | Traditional and JSON log formats |
| Archive / SOS | `analyze_archive`, `investigate_slow_searches`, `validate_configuration`, `compare_dse_configs` | Inventory, slow-search counts with source references, offline config lint, full dse.ldif diff |
| Users & Groups | list/search/inspect users, active/locked filters, groups | Count-only in privacy mode |
| Advanced | `ldap_search`, `run_monitor`, `list_servers`, cn=config resources | Generic search (sensitive-data mode only) |
| Operability | `service_liveness`, `service_readiness`, `get_capabilities` | Check the MCP process, validate configuration, and discover which tools can run on each source |
| Support cases | `inspect_log_coverage`, `collect_case_snapshot`, `correlate_incident_window`, `render_case_packet` | Check log time spans, collect evidence, correlate events and render a case packet |

The 389 DS provider offers nine prompts. For support work, start with `intake_389ds_support_case(symptom)`, investigate a time range with `build_389ds_incident_timeline(incident_window)`, and prepare a handoff with `prepare_389ds_escalation(ask)`. The [prompt reference](https://github.com/droideck/ldap-assistant-mcp/blob/main/src/ldap_assistant_mcp/dirsrv_mcp/TOOLS.md#prompts) lists all nine.

Three resource forms expose live configuration. Use `config://config-all` or `config://config-attribute/{attribute}` for a single configured server and `ldap://{server_name}/config` for a named server. Credential fields are withheld in both privacy modes.

For startup troubleshooting, run `ldap-assistant-mcp doctor --json`. Add `--connect --server ALIAS` to probe a specific source. To save an owner-only JSON report with versions and a redacted configuration fingerprint, run `ldap-assistant-mcp support-bundle --output bundle.json`.

## Environment Variable Reference

| Variable | Default | Purpose |
|----------|---------|---------|
| `LDAP_SERVERS_CONFIG` | – | Absolute path to `servers.json` (multi-server config; preferred) |
| `LDAP_PROVIDER` | `dirsrv` | Server implementation. Only `dirsrv` (389 DS) is supported; `openldap` requires the opt-in flag below |
| `LDAP_MCP_EXPERIMENTAL_OPENLDAP` | `false` | Opt in to the experimental OpenLDAP provider (two tools, **no privacy guarantees**) |
| `LDAP_MCP_EXPOSE_SENSITIVE_DATA` | `false` | Disable privacy mode (see [Privacy Mode](#privacy-mode)) |
| `LDAP_MCP_DEBUG` | `false` | Enable debug logging and tracebacks in tool errors |
| `LDAP_MCP_TOOL_TIMEOUT` | `30` | Per-tool-call timeout in seconds |
| `LDAP_MCP_MAX_TOOL_TIMEOUT` | `120` | Timeout ceiling for heavy tools (`first_look`, archive comparison, …) |
| `LDAP_MCP_METRICS_ENABLED` | `false` | Enable local activity metrics and optional feedback tools (389 DS only) |
| `LDAP_MCP_METRICS_FILE` | unset | Explicit local JSONL destination; required when metrics are enabled |
| `LDAP_MCP_METRICS_MAX_BYTES` | `52428800` | File size cap; collection stops at the cap without deleting existing records |
| `LDAP_CONNECT_TIMEOUT` | `30` | LDAP network/operation timeout in seconds (prevents hangs on unreachable servers) |

Single-server fallback (used only when `LDAP_SERVERS_CONFIG` is not set):

| Variable | Default | Purpose |
|----------|---------|---------|
| `LDAP_URL` | – | Full `ldap://` or `ldaps://` URL (alternative to hostname/port/SSL vars) |
| `LDAP_HOSTNAME` / `LDAP_PORT` / `LDAP_USE_SSL` | `localhost` / `389` / `false` | Connection parameters |
| `LDAP_BASE_DN` | – | Default search base |
| `LDAP_BIND_DN` / `LDAP_BIND_PASSWORD` | `cn=Directory Manager` / – | Bind credentials (no default password) |
| `LDAP_AUTH_METHOD` | `simple` | `simple` or `anonymous` (the only implemented binds; LDAPI/SASL EXTERNAL is selected via `LDAP_USE_LDAPI`, not here) |
| `LDAP_IS_LOCAL` / `LDAP_SERVERID` | `false` / – | Enable local-instance features (logs, disk, certs) |
| `LDAP_USE_LDAPI` | `false` | Connect over the local Unix socket. Set `LDAP_IS_LOCAL=true` and `LDAP_SERVERID`, and omit `LDAP_URL`. |
| `LDAP_IS_OFFLINE` | `false` | Treat the local instance as stopped (offline mode) |
| `LDAP_TLS_VERIFY` | `true` | Verify the server certificate on remote `ldaps://` connections (set `false` only for trusted labs) |

## Troubleshooting

| Symptom | Cause / Fix |
|---------|-------------|
| `python-ldap` fails to build during install | Missing system headers — see the [install playbook](https://github.com/droideck/ldap-assistant-mcp/blob/main/docs/playbooks/install-troubleshooting.md#python-ldap-build-failures) |
| Tools report a default `localhost` server instead of your config | `LDAP_SERVERS_CONFIG` not set or not loadable in the MCP client config — see [servers.json path resolution](https://github.com/droideck/ldap-assistant-mcp/blob/main/docs/playbooks/install-troubleshooting.md#serversjson-path-resolution) |
| `list_*` tools return only counts; `ldap_search`/`get_user_details` refuse to run | That's privacy mode (default, working as intended) — see [Privacy Mode](#privacy-mode) |
| "requires a running server with a live LDAP connection" errors | The target is an offline/archive server — the error message lists the tools that do work there |
| LDAPI connection fails for a local server | Check `serverid` has no `slapd-` prefix and the instance socket exists |

No LDAP server to test against? The [Development Guide](https://github.com/droideck/ldap-assistant-mcp/blob/main/docs/DEVELOPMENT.md) spins up test containers with Docker or Podman.

## Limitations

- **Beta** — Tool schemas, output formats, and configuration fields may change before 1.0.0
- **LLM interpretation** — Tools return accurate data, but the LLM interprets it. Hallucinations are possible. Always verify recommendations before acting.
- **Read-only** — No write operations yet
- **Plain text passwords** — Use restrictive file permissions on config files
- **STDIO transport only** — No HTTP/SSE support yet

## Documentation

| Document | Description |
|----------|-------------|
| [Changelog](https://github.com/droideck/ldap-assistant-mcp/blob/main/CHANGELOG.md) | Version history and release notes |
| [Archive / SOS playbook](https://github.com/droideck/ldap-assistant-mcp/blob/main/docs/playbooks/archive-sos.md) | Summarize an SOS report before opening the case |
| [Install playbook](https://github.com/droideck/ldap-assistant-mcp/blob/main/docs/playbooks/install-troubleshooting.md) | python-ldap builds, WSL2, uvx, config path resolution |
| [Development Guide](https://github.com/droideck/ldap-assistant-mcp/blob/main/docs/DEVELOPMENT.md) | Dev environment setup, configuration, architecture |
| [Testing Guide](https://github.com/droideck/ldap-assistant-mcp/blob/main/docs/TESTING.md) | Running and writing tests |
| [Contributing Guide](https://github.com/droideck/ldap-assistant-mcp/blob/main/docs/CONTRIBUTING.md) | How to contribute |
| [Release Checklist](https://github.com/droideck/ldap-assistant-mcp/blob/main/docs/RELEASE.md) | How releases are cut and verified |
| [389 DS Tools](https://github.com/droideck/ldap-assistant-mcp/blob/main/src/ldap_assistant_mcp/dirsrv_mcp/TOOLS.md) | 389 Directory Server tools reference |
| [OpenLDAP Tools](https://github.com/droideck/ldap-assistant-mcp/blob/main/src/ldap_assistant_mcp/openldap_mcp/TOOLS.md) | OpenLDAP tools reference (experimental, opt-in only) |

## License

[GPL-3.0-or-later](https://github.com/droideck/ldap-assistant-mcp/blob/main/LICENSE). Built on [lib389](https://pypi.org/project/lib389/) (the official 389 Directory Server administration library) and [FastMCP](https://gofastmcp.com).

## References

- [PyPI package](https://pypi.org/project/ldap-assistant-mcp/)
- [Official MCP Registry](https://registry.modelcontextprotocol.io) — listed as `io.github.droideck/ldap-assistant-mcp`
- [Model Context Protocol](https://modelcontextprotocol.io/introduction)
- [389 Directory Server](https://www.port389.org/docs/389ds/documentation.html)
- [FastMCP 3](https://gofastmcp.com)
