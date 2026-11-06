# Optional local metrics

Metrics record tool activity and separately attributed feedback. They do not
measure engineer effort, identify engineers, or calculate hours saved. Collection
is disabled by default and never uploads data.

## Enable and collect

Set these in the MCP host's server environment:

```text
LDAP_MCP_METRICS_ENABLED=true
LDAP_MCP_METRICS_FILE=/absolute/path/to/metrics.jsonl
LDAP_MCP_METRICS_MAX_BYTES=52428800
```

Alternatively, add `metrics_enabled`, `metrics_file`, and `metrics_max_bytes` to
the configuration's `settings` object. JSON values override their environment
equivalents. An explicit file is required when enabled; relative paths resolve
from the process working directory. The parent directory must already exist.

Collection starts with the server lifespan, using a bounded 1,024-event queue
and one background writer. The file is created with owner-only permissions.
Existing files must be regular, owned by the current user, owner-only, and not
symlinks or hard links. Only one process can own a destination at a time. Use a
separate destination for each running MCP server. Existing records are appended,
never replaced. A restart separates any torn tail from new records.

The default cap is 50 MiB. At the file cap, queue exhaustion, or write failure,
collection stops and emits a fixed, content-free warning. Diagnostic calls
continue; `get_metrics_activity` exposes degraded state and dropped-event counts.
Accepted queued records are drained when possible. A normal shutdown records run
completion and loss counters. When the destination cannot accept that record,
the report flags the missing run completion. A hard process crash can lose queued
records; file writes are not an fsync/power-loss durability guarantee.

Collect files locally after stopping the owning MCP server. Retention and copying
are operator-controlled: nothing rotates, uploads, or deletes automatically. To
resume after reaching capacity, select a new destination and restart. Setting
`metrics_enabled=false` disables collection and both feedback tools; old files
remain untouched. No metrics files, identifiers, or workers are created when off.

## What is recorded

Schema version 1 contains run start/stop and tool start/finish events, random
run/session/call IDs, UTC timestamps, package version, category, configured target
mode, elapsed milliseconds, execution outcome, evidence completeness, and
allowlisted error codes. `returned` means a result was returned; it does not mean
the result was useful, complete, correct, or that the directory was healthy.
Unreported completeness stays `unknown`.

Categories distinguish configuration, logs, comparisons, archive intake,
evidence/handoff preparation, other diagnostics, and metrics administration.
All DS tool calls are observed. Prompts, resources, and OpenLDAP are outside this
initial collection scope. Unknown tool names are recorded as `other`, never
copied from untrusted requests.

Arguments, results, server names, paths, DNs, credentials, exception text, and
free-text feedback are never stored. The same restrictions apply with debug
enabled and with sensitive diagnostic output enabled.

Canonical request arguments, including schema defaults, feed a session-keyed
HMAC held only in memory. Only the fingerprint is recorded. Identical requests
within a session can therefore be counted without retaining arguments or a
cross-session identifier. Different spellings/types that happen to resolve to
the same request are not generally normalized. Repeated observations may be
useful; the report calls them repeated requests, not wasted or completed work.

## Optional feedback

Use `get_metrics_activity(limit=20)` to obtain safe call summaries and IDs for the
current session. It returns at most 100 entries per request and retains the last
256 diagnostic calls. Feedback can reference 1–100 of those calls:

| Field | Values (default `unknown`) |
|---|---|
| `usefulness` | `useful`, `partly_useful`, `not_useful`, `unknown` |
| `verification` | `passed`, `failed`, `not_checked`, `unknown` |
| `rework` | `needed`, `completed`, `none`, `unknown` |
| `fallback` | `partial`, `full`, `none`, `unknown` |
| `reporter` | `assistant`, `human`, `host`, `unknown` |

`record_metrics_feedback` appends these assessments and returns a write receipt.
Unknown, expired, and other-session references are refused. Identical submissions
reuse their receipt, including concurrent retries; conflicting assessments are
retained. A stalled writer can return `recorded=null` with `write_pending`; retry
the identical assessment to query that same receipt. Failed writes return
`recorded=false`. Feedback is bounded to 1,024 retained submissions per session;
entries expire when their referenced calls leave the recent-call window.

Reporter identity is caller-declared, not authenticated. An assistant uses
`reporter=assistant` for its own assessment and must not invent human review.
Missing feedback remains unknown. No engineer is required to enter time, repeat
a case, or provide feedback. This tool writes local metrics only, so its MCP
annotation explicitly describes a side effect without implying LDAP write access.

## Offline reports

```bash
ldap-assistant-mcp metrics-report metrics.jsonl collected-older.jsonl
ldap-assistant-mcp metrics-report metrics.jsonl --json
```

This command does not construct an MCP server or load LDAP configuration. Exit
code 0 means no collection/import gaps were detected (or the input is empty);
2 means incomplete data, including unreadable inputs. Reports distinguish empty
data from observed activity. These codes do not grade product effectiveness.

Reports include attempts, outcomes, completeness, repeated requests, runtime
total/median/p95/max, feedback coverage and conflicts, and breakdowns by UTC day,
package version, session, tool, category, and mode. Feedback distributions count
assessment records; coverage counts distinct referenced diagnostic calls. Reporter
categories remain separate. Metrics administration is reported separately.

Overlapping imports are deduplicated by event ID. Malformed/oversized records,
unsupported schemas, conflicting IDs, unfinished calls, missing run boundaries,
and reported loss are flagged without printing record contents. A missing start
or stop can mean a crash, lost records, or an incomplete export. Even a clean
import cannot detect entirely absent files. Never infer adoption by engineer or
completed investigations from session counts.

## Calibrate and evaluate the pilot

Before the pilot, choose a small representative set of SOS questions covering
configuration extraction, relevant log analysis, configuration comparison, and
evidence preparation, including individual follow-up questions. Record expected
evidence and an answer-quality rubric before running comparisons. The pilot
owner performs this exercise; pilot engineers do not repeat their cases.

Use equivalent questions to compare the same MCP client with LDAP Assistant
enabled and disabled.
Counterbalance order where possible to reduce learning effects. Record hands-on
effort for obtaining a usable answer, including checking, corrections, retries,
and manual fallback. Tool runtime alone is not this effort. Retain unsuccessful
and partial outcomes. Document sample selection, versions, uncertainty, and
conservative per-work-category estimates rather than selecting only successes.

The initial falsifiable hypothesis is **50% lower effort** for the specified toil
work. This is an evaluation target, not a constant in the collector. Record the
target, minimum usable sample, acceptable answer quality, review sampling method,
and maximum follow-up duration before the pilot begins. Those choices can evolve
for a later explicitly versioned evaluation, without changing observed events.

During the pilot, review a sample of outputs for usefulness, verification,
correction, and fallback. Optional feedback helps select and interpret that
sample but does not replace independent review. Group related calls into reviewed
units of work; repeated calls and overlapping workflows cannot each earn savings.
Unlinked or unreviewed activity cannot establish completed tasks. Use calibration
estimates that include checking and rework; retain negative savings rather than
clamping them to zero. Keep raw observations, reported assessments, and derived
estimates distinguishable in the evaluation.

After the first three months, compare actual usage and conservative estimated
benefit with development, maintenance, and continuing operating cost. If usage is
insufficient or rework removes the benefit, narrow the scope or stop the rollout.
If evidence is inconclusive, use the predeclared bounded follow-up or stop; do not
claim demonstrated ROI. This release supplies collection and analysis, not an
automated ROI calculator or an employee-performance measure.

## Extending collection

The metrics package separates typed event schemas, the tool/category/evidence
registry, session collection, storage, middleware, and reporting. Add public tool
names and explicit evidence extractors to the registry; generic activity already
covers newly added DS tools. Add dimensions through reviewed typed fields and
privacy tests, never through arbitrary argument/result dictionaries. Version
incompatible schemas and extend the importer explicitly. Additional providers,
work-item correlation, transports, sinks, or scopes require their own opt-in
design and compatibility/privacy tests; they do not alter prior observations.
