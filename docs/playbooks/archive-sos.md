# Playbook: Summarize an SOS Report Before Opening the Case

**Symptom:** a customer or colleague hands you an SOS report (or a tarball of
`/etc/dirsrv` + logs) from a 389 Directory Server machine and asks "what's
wrong?". You want a structured summary — version, configuration problems,
error patterns, what changed — before you read a single raw file or open the
support case.

Everything in this playbook runs **without any LDAP connection** and works
with privacy mode on (the default). The archive never leaves your machine.

## What the assistant can read from an SOS report

| Data | Location inside the report | Used by |
|------|---------------------------|---------|
| Instance configuration | `etc/dirsrv/slapd-<inst>/dse.ldif` | `analyze_archive`, `validate_configuration`, `compare_dse_configs`, config/index tools |
| Access / error / audit logs | `var/log/dirsrv/slapd-<inst>/` | `analyze_*_log`, `parse_*_log`, `find_unindexed_searches` |
| `dsctl healthcheck` output captured by sos | `sos_commands/dirsrv/dsctl_slapd-<inst>_healthcheck` | `analyze_archive` |
| Schema and NSS cert databases | `etc/dirsrv/slapd-<inst>/` | inventory only |

Three layouts are auto-detected: a full SOS report (as above), a manual
extract (a `slapd-<inst>/` directory), and config-only (a bare `dse.ldif`).
Tarballs (`.tar`, `.tar.gz`, `.tar.xz`) are accepted directly — no need to
extract first.

## Setup

Add an archive entry to `servers.json` (no credentials needed):

```json
{
  "servers": [
    {
      "name": "customer-sos",
      "provider_type": "389ds",
      "is_archive": true,
      "archive_path": "/cases/01234567/sosreport-prod01-2026-06-28.tar.xz",
      "instance_name": "slapd-userroot"
    }
  ]
}
```

- If a case contains several SOS reports, set `archive_path` to the specific
  tarball or extracted report directory you want to investigate.
- `instance_name` is only needed when the report contains **multiple**
  instances; omit it otherwise.
- For a logs-only or unusually laid-out extract, `config_path` and
  `logs_path` can point at the directories explicitly.

## Managed stdio clients

Register the installed wheel's executable once in the shared client configuration.
Launch a fresh process per case, with a case-specific inventory visible inside that
case's container. The launcher must supply the inventory path for each launch.
The paths below illustrate a case-private mount and a shared Python 3.11 environment.

```json
{
  "mcpServers": {
    "ldap": {
      "command": "/opt/ldap-assistant/bin/ldap-assistant-mcp",
      "env": {"LDAP_SERVERS_CONFIG": "/case/ldap/servers.json"}
    }
  }
}
```

Start with archive entries only. Keep reports under separate, immutable names
for the duration of the case. For example, the inventory can contain:

```json
{"servers": [
  {"name": "incident", "is_archive": true, "archive_path": "reports/first.tar.xz",
   "instance_name": "slapd-userroot", "instance_ref": "a", "captured_at": "2026-11-29T18:00:00Z"},
  {"name": "followup", "is_archive": true, "archive_path": "reports/second",
   "instance_name": "slapd-userroot", "instance_ref": "a"}
]}
```

Both names and instance references reach the model. Choose neutral labels.
Assign the same reference only when the engineer has established the relationship.
Collection time describes the snapshot. Use `inspect_log_coverage` for the time
span present in its logs. If current-state access is authorized, provision a
separate read-only live entry with its own alias, verified TLS and a protected
password file. Restart the case process after updating its inventory.

Call `list_servers`, run `investigate_slow_searches` separately for each archive,
then call `compare_dse_configs` with both aliases and `section="indexes"`. For a
requested current observation, pass the live alias explicitly to `list_indexes`.
For pilot acceptance, repeat from the managed case image in two isolated cases
and verify each client discovers only its own inventory. The Goose one-report
recipe uses the separate `serve-archive` profile.

## Investigate slow searches from the command line

Select the affected instance in the inventory and use the incident times from
the operator. The following command checks Sunday, November 29, 10:00–10:10
a.m. Pacific. It runs locally without an MCP client, Goose, or a model.

```sh
ldap-assistant-mcp slow-searches --config servers.json --server customer-sos \
  --start 2026-11-29T18:00:00Z --end 2026-11-29T18:10:00Z
```

Add `--json` for the structured report. An MCP client can call
`investigate_slow_searches` with the same `server_name`, `start`, and `end`.
Both scan the current access log and available rotations. The denominator is
completed searches with a usable server-side `etime` in the inclusive window.
A search is slow when its own `RESULT` has tag 101 and `etime > 1` second.
Tag 97 identifies a bind. A request that never logged a completion contributes
no timing. Index notes describe the cited operation and do not establish a cause.

Each citation identifies a physical line or line range in the selected
instance's decompressed access log. From its log directory, compare the
reported SHA-256 and inspect the cited records. For example, the slow-search
fixture cites lines 4 and 6 of this rotation.

```sh
gzip -dc access.20261129-102000.gz | sha256sum
gzip -dc access.20261129-102000.gz | sed -n '4p;6p'
```

For an uncompressed file, run `sha256sum access` and `sed` directly on the
file. For an unusual rotation name, the report gives a source number and
digest. Number the rotations in filename order starting at one, with the
current file last. Counts cover every matching record. Citations show at
most five per result type in each of the slow, within-threshold, and untimed
groups. The CLI exits 0 for a complete reading of the supplied evidence and
2 for a partial or unavailable finding. Check the reported gaps before using
a count. The archive can only account for the log files it contains.

## Investigate slow searches with Goose

Install this build of LDAP Assistant. Its wheel includes a Goose recipe and the
`serve-archive` stdio command, which any MCP client can launch. The command
registers only `investigate_slow_searches` and has no prompts or resources.
The normal server and the standalone `slow-searches` CLI remain available.

In a neutral working directory, save the single archive entry from **Setup** as
`ldap-archive-case.json`. Use `archive_path` and, for a multi-instance
archive, `instance_name`. The profile rejects live, offline or multiple targets,
separate config/log path overrides, and enabled debug, metrics or sensitive-data
exposure. It always presents the selected target to the model as `archive`.

Use the Python environment where LDAP Assistant is installed to locate its recipe.
Run the **installed** recipe in place so Goose finds the matching executable.
Select the intended inference provider and model in your Goose configuration.

```sh
recipe="$(python -c 'import sysconfig; print(sysconfig.get_path("data"))')/share/ldap-assistant-mcp/recipes/goose-archive-slow-searches.yaml"
GOOSE_MODE=approve goose run --recipe "$recipe" \
  --params start=2026-11-29T18:00:00Z --params end=2026-11-29T18:10:00Z
```

The provider sees the incident window, Goose's prompt and workspace context, and
the tool schema. On the next turn it receives the finding, the neutral alias,
coverage and gaps, counts and timings by operation type, index-note codes,
and evidence references with rotation names, line numbers and file hashes.
Keep the archive and inventory outside the prompt. Goose can also retain the
result in its local session and provider request logs, including with
`--no-session` on Fedora Goose 1.45.0.

LDAP Assistant enforces the extension's tool list. Other Goose versions or
providers can add capabilities of their own. For example, Goose 1.61.1
registers its host-side `load_skill` separately. To check the model-visible list and
payload on a particular installed Goose version, run the following from the
LDAP Assistant source tree, with its matching wheel and Goose on your path.
This uses a fresh Goose profile, a loopback Responses endpoint and both bundled
synthetic SOS fixtures. It saves the complete JSON request bodies and decoded tool
results in a new directory and checks that exactly one tool reached the endpoint.

```sh
python tests/goose_archive_wire.py --output ./synthetic-wire-results
```

## Step 1 — Inventory: `analyze_archive`

> *"Analyze the customer-sos archive — what are we looking at?"*

Always start here. It returns:

- **Source type** (`sos_report`, `manual_extract`, `config_only`) and instance name
- **DS version** and port configuration from dse.ldif
- **Data inventory** — which logs, schema, and certificate files are actually
  present (so you know which follow-up tools have data to work with)
- **Configuration summary** — backends, suffixes, plugins, replication
  enabled or not
- **Parsed `dsctl healthcheck` results** if sos captured them — these are the
  customer machine's own lint findings at collection time

**Expected findings:** the healthcheck section is the fastest signal — real
`DS Lint Error` blocks (severity, details, resolution) parsed from the sos
output. An empty inventory row tells you what you *cannot* analyze (e.g. no
audit log collected).

## Step 2 — Static config lint: `validate_configuration`

> *"Validate the configuration in the customer-sos archive."*

If a setting is missing from dse.ldif, the result lists the affected check in
`checks_failed` and reports partial evidence.

Runs the offline equivalent of `run_healthcheck` against dse.ldif: nsState
(replica clock skew), password storage scheme, TLS minimum version, access
log buffering, audit logging, TLS/SSL enablement, anonymous access. Findings
come back in the same severity/description/remediation format as
`run_healthcheck`.

**Expected findings:** weak password schemes, `sslVersionMin` below TLS1.2,
audit logging disabled, unrestricted anonymous access.

## Step 3 — Logs: `analyze_error_log`, `analyze_access_log`

> *"Analyze the error log in customer-sos — what are the most common errors?"*
> *"Analyze the access log for the last day covered by the report."*

- `analyze_error_log` — severity counts, component counts, recurring error
  patterns. Filter with `severity="ERR"` or `component="replication"` to
  drill in.
- `analyze_access_log` — operation statistics, failed operations, slow
  operations, unindexed search count. `include_archived_logs=true` also scans
  rotated access logs; error/audit analysis reads the current file only.
- `find_unindexed_searches` — pulls the actual unindexed (`notes=U/A`)
  queries out of the access log, aggregated by filter. Traditional-format
  access logs only; on a JSON-logging instance use `analyze_access_log`
  (its unindexed count handles both formats).
- `analyze_audit_log` — change-type and actor statistics, if the report
  includes an audit log.

These return **statistics only** and are privacy-safe. The `parse_*_log`
variants return full log entries and require
`LDAP_MCP_EXPOSE_SENSITIVE_DATA=true` — only enable that with a local or
private model.

**Expected findings:** replication component errors, disk/BDB warnings,
spikes of err=32/err=49, slow or unindexed searches matching the reported
symptom window.

## Step 4 — Diff against known-good: `compare_dse_configs`

If you have a baseline — an SOS report from before the problem started, a
lab instance's config, or another supplier in the same topology — add it as a
second archive server and compare:

> *"Compare dse.ldif between customer-sos and baseline-sos, replication
> section only."*

`compare_dse_configs(server1, server2, section=...)` diffs **every entry** in
dse.ldif (not just `cn=config`). `section` narrows it: `plugins`, `indexes`,
`replication`, `security`, `backends`, `config`, or `all`.

**Expected findings:** the "what changed" answer — entries present on only
one side, per-attribute differences (credential attributes are always
redacted).

## What these tools cannot know

- **Runtime state.** An SOS report is a snapshot of config + logs. There is
  no cn=monitor data: no current connections, cache hit ratios, replication
  lag, or thread state. Statements about *current* behavior are
  extrapolation.
- **Whether the config still matches production.** The customer may have
  changed things since collection.
- **Directory data.** User entries, group membership, and database contents
  are not in an SOS report — only configuration and logs.
- **Log coverage gaps.** sos truncates/rotates collection; the window in the
  report may not include the incident. Check log timestamps in the
  `analyze_archive` inventory first.
- **Root cause vs. symptom.** The LLM interprets the findings; verify its
  narrative against the raw findings before writing it into the case.

## Verify on the customer system (safe, read-only)

Ask the customer (or run on the live system, if you have access) to confirm
findings from the archive analysis:

```bash
# The same lint the archive tools approximate, but live:
dsctl <instance> healthcheck

# Replication: full topology report and per-suffix status
dsconf <instance> replication monitor
dsconf <instance> replication status --suffix "dc=example,dc=com"

# Current runtime counters that the SOS report cannot contain:
dsconf <instance> monitor server
dsconf <instance> monitor dbmon
dsconf <instance> monitor disk

# Config values flagged by validate_configuration / compare_dse_configs:
dsconf <instance> config get nsslapd-auditlog-logging-enabled
dsconf <instance> backend suffix list
dsconf <instance> plugin list
```

All of these are read-only. Do not act on remediation suggestions (index
rebuilds, config changes) without normal change control.

## Quick reference: the four questions in order

1. "Analyze the `<name>` archive" → `analyze_archive`
2. "Validate its configuration" → `validate_configuration`
3. "What do the error and access logs show?" → `analyze_error_log`, `analyze_access_log`
4. "What changed vs. `<baseline>`?" → `compare_dse_configs`

The `archive_investigation` MCP prompt walks through the same sequence
interactively.
