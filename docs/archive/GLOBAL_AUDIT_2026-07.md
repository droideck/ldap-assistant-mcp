<!-- ARCHIVED DOCUMENT — do not update. -->
<!-- Source: docs/GLOBAL_AUDIT_AND_IMPROVEMENT_PLAN.md as of branches backup/pre-split (fa72ac8) and backup/pre-reshape (cd38ea0); identical on both. -->
<!-- Original content sha256: 3df5f24fee5e43a276564031510881c5fe46e96478dcce59c861ef8318b38f93 (matches audit_sha256 in the retired docs/implementation/ROADMAP.json). -->
<!-- Audit dated 2026-07-09 against commit 2bbb6f1 (v0.5.0). Superseded by docs/ROADMAP-1.0.md on 2026-08-24. -->

# LDAP Assistant MCP: Global Audit and Improvement Plan

- **Audit date:** 2026-07-09
- **Audited commit:** `2bbb6f1b2ece167184442162d3cf7fd008696505` (`main`)
- **Product version:** `0.5.0`
- **Scope:** architecture, correctness, security/privacy, 389 DS domain behavior, MCP contract, scale, tests/CI/release, documentation/onboarding, and customer/support workflows
- **Deliverable status:** implementation plan; no product source fixes are included in this audit

## Contents

- [Decision and release posture](#executive-decision)
- [Evidence and current architecture](#audit-evidence-and-baseline)
- [Trust blockers and traceability](#trust-blockers)
- [Prioritized remediation backlog](#prioritized-remediation-backlog)
- [Case-oriented Skill roadmap](#case-oriented-skill-roadmap)
- [Delivery plan and confirmed defects](#delivery-plan)
- [Test and evaluation strategy](#test-and-evaluation-strategy)
- [Documentation and product strategy](#documentation-and-onboarding-plan)
- [Outcome roadmap and implementation sequence](#six-month-outcome-roadmap)
- [Audit method, ledger, and references](#audit-method-and-limits)

## Executive decision

LDAP Assistant MCP has a valuable diagnostic core: 42 read-only tools, strong live/local/offline/archive coverage, privacy-aware output handling, and a large automated test suite. It is suitable for controlled beta evaluation.

It is not yet safe to position as a trustworthy autonomous support engineer. Several confirmed paths turn missing evidence into a healthy result, privacy is enforced by conventions spread across tool modules rather than at the final egress boundary, privileged simple binds can use cleartext LDAP, some filtered log statistics are wrong, and the release workflow can publish a tag without running tests. These are trust failures, not polish issues.

The best next move is **not another broad batch of standalone diagnostic tools**. The product should evolve in this order:

1. Make every result truthful about evidence coverage, uncertainty, and failure.
2. Close transport, credential, privacy, and action-safety gaps.
3. Establish typed MCP contracts, strict configuration, bounded execution, and reliable releases.
4. Build case-oriented Skills over the deterministic collectors.
5. Add correlation, baselines, case artifacts, and optional knowledge integration.

The product north star should be:

> Turn a symptom, live server, stopped instance, or SOS report into a privacy-safe, evidence-linked, engineering-ready case brief in minutes—without silently inventing certainty or recommending an unsafe action.

## Release recommendation

| Release posture | Recommendation |
|---|---|
| Current `0.5.0` | Keep the beta/internal-evaluation wording. Do not claim that privacy mode prevents all identifying data from leaving the process or that healthy results prove the system was fully observed. |
| `0.5.1` security/correctness hotfix | Redact stderr, close credential-output gaps, correct confirmed false-healthy/log-count defects, gate releases, refresh the lock, and quarantine unsupported OpenLDAP claims. Do not increase adoption yet. |
| `0.6.0` contract-breaking hardening | Ship strict configuration, the secure-transport migration/plaintext-bind rejection, typed Evidence/Error/Action contracts, changed MCP failure semantics, capability discovery, bounded results, and the first three case Skills. Publish migration guidance; do not broaden adoption before this release. |
| `0.7.0` | Add the eight deep-incident Skills, snapshot comparison, expanded correlation/rendering, and scenario evals. |
| `0.8.0` | Add known-issue explanation, upgrade/baseline/resilience/data-sharing workflows and the support learning loop. |
| `1.0.0` | Require a published compatibility contract, zero observed privacy-canary leaks in the versioned release corpus, calibrated scenario evals, locked/reproducible releases, and support acceptance metrics. |

## Audit evidence and baseline

### Repository shape

- Python package: 13,291 source lines under `src/ldap_assistant_mcp`.
- Tests: 16,575 Python test lines and 994 collected tests.
- MCP surface: 42 tools, 6 prompts, 1 fixed resource, and 1 resource template.
- Supported product path: 389 Directory Server. OpenLDAP is an experimental two-tool path.
- Runtime modes: remote live, local live, local offline, and archive/SOS.
- Distribution: PyPI wheel/sdist, stdio transport, MCP Registry manifest, tag-driven GitHub release.

### Commands run

| Check | Result | Interpretation |
|---|---|---|
| `.venv/bin/pytest -m "not live" -q` | 856 passed, 24 skipped, 114 deselected, 11 warnings | Fast unit/offline/archive baseline passes. |
| `./scripts/ds-test.sh --no-clean` | 983 passed, 11 skipped, 0 failed; pytest 22.68s, end-to-end 37.78s | Remote Docker integration path passes against three 389 DS containers. Local/offline integration paths are separate and were skipped here. |
| `.venv/bin/ruff check src tests` | Pass | The configured lint gate is intentionally narrow (`F` and `E9` only). |
| Extended Ruff complexity rules | 140 findings | Large registration functions and tool bodies have high branch/statement complexity. |
| Clean wheel/sdist build + `twine check` | Pass | Package artifacts build and validate. |
| `uv pip check --python .venv/bin/python` | Pass | Installed packages are internally compatible. |
| `uv lock --check` | **Fail** | The committed lock is stale; its project entry still says `0.4.0`. |
| `pip-audit` over the frozen production lock | **26 advisory matches in 9 packages** | Reachability varies, but direct `python-ldap 3.4.4` has fixes in `3.4.5`; refresh and gate the lock. |
| Tool-selection eval | 36/39, 92% | The 80% gate passes, but the scorer is metadata keyword overlap and several gold routes are impossible in the stated mode. |
| FastMCP 3.4.2 protocol inspection | 46,299-byte tool-list contract; 42/42 generic output schemas; 0 tool titles; 0 task-capable tools | The surface is discoverable but expensive and not machine-validatable. |

The full Docker run also reproduced dependency drift in `scripts/ds-test.sh`: installation selected FastMCP 3.4.4/lib389 3.3.0/python-ldap 3.4.7, then plain `uv run pytest` re-synced the environment to the stale lock (FastMCP 3.4.2/lib389 3.1.3/python-ldap 3.4.4). CI already avoids this with `uv run --no-sync`; the local script does not.

### Current architecture

```mermaid
flowchart LR
    C["MCP client (stdio)"] --> F["main.create_server"]
    F --> P{"Process-wide provider"}
    P --> D["DirSrvMCP"]
    P --> O["Experimental OpenLDAPMCP"]
    D --> S["42 tools / 6 prompts / 2 resource forms"]
    S --> M["Logging / timeout / size middleware"]
    S --> R["Per-module result shaping and privacy sanitizers"]
    S --> CM["ConnectionManager"]
    CM --> L["Live remote/local lib389"]
    CM --> OF["Stopped local instance"]
    CM --> A["Archive extraction + ArchiveDirSrv"]
    L --> OUT["Ad hoc dictionaries"]
    OF --> OUT
    A --> OUT
    OUT --> R
    R --> C
```

Key entrypoints and flows:

- Console entry: [pyproject.toml:35-36](../pyproject.toml#L35-L36) → [main.py:95-99](../src/ldap_assistant_mcp/main.py#L95-L99).
- FastMCP entry: [fastmcp.json:3-6](../fastmcp.json#L3-L6) → [main.py:41-69](../src/ldap_assistant_mcp/main.py#L41-L69).
- Configuration precedence: explicit path → `LDAP_SERVERS_CONFIG` → environment fallback in [loader.py:81-157](../src/ldap_assistant_mcp/config/loader.py#L81-L157).
- Server assembly and middleware: [server.py:87-170](../src/ldap_assistant_mcp/dirsrv_mcp/server.py#L87-L170).
- Per-call connection lifecycle: [server.py:574-587](../src/ldap_assistant_mcp/dirsrv_mcp/server.py#L574-L587) and [connection.py:253-474](../src/ldap_assistant_mcp/dirsrv_mcp/connection.py#L253-L474).
- Archive discovery/extraction: [loader.py:47-171](../src/ldap_assistant_mcp/dirsrv_mcp/archive/loader.py#L47-L171).
- Manual tool registration: [tools/__init__.py:3-29](../src/ldap_assistant_mcp/dirsrv_mcp/tools/__init__.py#L3-L29) and [server.py:559-572](../src/ldap_assistant_mcp/dirsrv_mcp/server.py#L559-L572).

## What should be preserved

- Read-only tool annotations and the default refusal to mutate directory data.
- Four-mode coverage, especially stopped-instance and SOS/archive workflows.
- Clear mode-specific `try_instead` guidance in many failure paths.
- Default privacy posture and deterministic pseudonyms within an investigation.
- Safe tar extraction filter, generic LDAP search size limit, response-size guard, masked unexpected errors, and bounded anonymization caches.
- Large unit/regression suite, Python 3.11-3.13 matrix, CodeQL, Dependabot, trusted PyPI publishing, and clean artifact construction.
- The separation between deterministic collectors and LLM interpretation. The collector should become more deterministic; root-cause reasoning should remain in a Skill/client workflow.

## Trust blockers

The following themes override the numeric debt score because they can produce credential exposure, privacy breach, wrong operational conclusions, or an untested public release.

| ID | Blocker | Confirmed evidence | Required outcome |
|---|---|---|---|
| TB-01 | Missing evidence becomes “healthy” | `health.py:634-651,1016-1031,1383-1407`; `performance.py:999-1014,1096-1135`; `replication.py:775-873`; `indexes.py:588-625,708-726` | Separate `condition` from `evidence_status`; healthy is impossible unless every required probe succeeded. |
| TB-02 | Privileged credentials can cross cleartext LDAP; OpenLDAP accepts weak certificates | `connection.py:299-308,383-420`; `README.md:101-106`; `openldap_mcp/server.py:102-112` | Reject remote simple bind over plaintext by default, support StartTLS/verified LDAPS, and quarantine OpenLDAP until it shares the security layer. |
| TB-03 | Credential attributes can escape generic search | `lib/privacy.py:62-70,612-624`; `tools/search.py:27-168` | Normalize LDAP attribute descriptions and enforce a comprehensive secret deny policy independently of privacy mode. |
| TB-04 | Privacy is not an egress guarantee | Per-module sanitizers; global sanitizer at `privacy.py:627-636`; raw INFO logs at `connection.py:220-234,323-329`; free-text gaps at `privacy.py:355-391` | Add final output/log privacy policy enforcement and adversarial canary tests across text, structured content, errors, resources, prompts, and stderr. |
| TB-05 | TLS/config typos fail unsafe or query the wrong server | `_coerce_bool` at `loader.py:330-335`; URL parsing at `loader.py:219-225`; empty config fallback at `server.py:201-228` + `core.py:426-431` | Versioned strict config model; reject unknown values/schemes/conflicts/duplicates/empty explicit configs. |
| TB-06 | Filtered and historical log results are misleading | Error/audit counters before filters at `logs.py:823-880,1009-1055`; wall-clock relative range at `logs.py:303-314`; unknown timestamps at `logs.py:328-350` | Count matched data, expose source totals separately, anchor archive-relative ranges to dataset end, and report timestamp contamination/coverage. |
| TB-07 | Release may publish without tests | `.github/workflows/release.yml:14-35`; pytest workflow does not trigger on tags; local false-green paths in `scripts/ds-test-local.sh:252-276` | Make release depend on reusable test/build/security jobs; remove swallowed install/test failures; validate every duplicated version/manifest. |
| TB-08 | Work is insufficiently bounded and cancellation is misleading | `middleware.py:42-60`; whole-file paths in `indexes.py:823-895`; unbounded lib389 list/filter paths in `users.py` and `groups.py`; archive limits at `archive/loader.py:26-32` | Server-side LDAP pagination/size limits, streaming parsers, per-source budgets, bounded concurrency, progress, and explicit continued-work semantics after timeout. |

### Trust-blocker traceability

| Blocker | Backlog | First PR(s) | Release gate | Exit test |
|---|---|---|---|---|
| TB-01 — false healthy | P0-01, P1-01, P1-18, P2-01 | PR 1, PR 5, PR 11 | `0.5.1` targeted fixes; `0.6.0` full contract | Every injected required-probe deny/failure/timeout returns partial/unknown; no healthy |
| TB-02 — insecure bind/TLS | P0-02, P1-12, P1-17 | PR 4, PR 6 | `0.6.0` breaking migration | Plaintext remote SIMPLE rejected; verified LDAPS/StartTLS and least-privilege fixtures pass |
| TB-03 — credential escape | P0-03 | PR 2 | `0.5.1` | Secret corpus including case/attribute options yields zero returned/logged values |
| TB-04 — privacy boundary | P0-04 | PR 2, PR 5, PR 6 | Hotfix stderr in `0.5.1`; typed egress in `0.6.0` | Zero observed canary leaks across every channel in the documented corpus |
| TB-05 — unsafe config | P0-05 | PR 4 | `0.6.0` breaking migration | Every invalid/ambiguous config fixture exits safely with a stable code |
| TB-06 — misleading logs/time | P0-06, P1-11, P1-18, P2-02 | PR 1, PR 8, PR 11 | Correct counters in `0.5.1`; unified MVP in `0.6.0`; post-MVP expansion in `0.7.0` | Format/filter/rotation/old-archive matrix has equivalent or explicit partial semantics |
| TB-07 — untested release | P0-07, P0-08, P0-10 | PR 3 | `0.5.1` | Exact tag SHA passes reusable tests/security/build before publishing identical attested hashes |
| TB-08 — unbounded work | P1-03, P1-06, P1-13, P1-18, P2-01 | PR 8, PR 9, PR 11 | Bounded MVP in `0.6.0`; fleet/domain expansion in `0.7.0` | Scale/cancel fixtures stay within calls/time/bytes/RSS and recover bulkhead capacity |

## Prioritization method

Debt items use the repository-audit scoring model:

```text
priority score = (impact + risk) × (6 - effort)
```

Impact, risk, and effort are each 1-5. A higher score is more attractive to schedule. P0 trust blockers still come first even when a larger architectural change has a lower score.

## Target product architecture

```mermaid
flowchart LR
    U["Customer / support engineer"] --> SK["Mode-aware Skills"]
    SK --> IN["Case intake + capability discovery"]
    IN --> TS["Typed ToolSpec registry"]
    TS --> COL["Bounded deterministic collectors"]
    COL --> PA["389 DS provider adapter"]
    PA --> SRC["Live / local / offline / SOS sources"]
    COL --> EE["EvidenceEnvelope"]
    EE --> PB["Final privacy + action-safety boundary"]
    PB --> COR["Timeline / correlation / comparison"]
    COR --> PKT["Customer, support, and engineering renderers"]
    PKT --> REG["Sanitized regression fixture / rule / KB feedback"]
```

Architecture principles:

1. **One honest provider now.** Support one 389 DS provider per process; reject mismatched `provider_type`. Quarantine or separately package OpenLDAP until it implements the same config, TLS, privacy, timeout, and result contracts.
2. **One config model.** Replace `LDAPServerConfig` + copied `ServerConfig` with one immutable, validated model and one registry.
3. **One tool source of truth.** A `ToolSpec` declares modes, locality, privacy class, timeout class, input/output models, alternatives, and evidence limitations. Generate decorators, docs, capability output, timeouts, and eval cases from it.
4. **One result contract.** Every tool returns a typed success, partial, or error envelope. An empty list is data only when the scan succeeded.
5. **Skills orchestrate; tools observe.** Avoid embedding an opaque agent loop in the MCP server. Skills own branching, hypotheses, questions, and rendering; tools remain deterministic and testable.
6. **Local-first remains the default.** Stdio is a feature for sensitive support data. Add remote HTTP only after an explicit authorization, tenancy, audit, rate-limit, and data-retention design.
7. **Keep mutation separate.** If write/remediation tools are ever added, ship them as a separately enabled surface with scoped credentials, approvals, audit records, backup/rollback, and destructive-operation gates.

### Tool and workflow sources of truth

ToolSpec should describe what one deterministic collector can do. Add a separate versioned WorkflowSpec for case-level behavior:

~~~yaml
workflow_id: diagnose-389ds-replication
version: 1
phase: diagnose
domain: replication
inputs:
  required: [symptom, suffix]
  conditional:
    - fields: [onset, timezone]
      required_for: [incident_window_correlation]
    - fields: [impact]
      required_for: [customer_update, escalation]
  discoverable: [ds_version, topology, capabilities, evidence]
  optional: [last_known_good, recent_change, workaround]
eligible_modes: [remote_live, local_live, local_offline, archive]
execution_class: interactive
privacy:
  class: operational_sensitive
  consent_gates: []
collectors:
  required: [get_capabilities, collect_case_snapshot]
  optional: [correlate_incident_window]
per_mode_required_probes:
  remote_live: [topology, agreement_state, replication_errors]
  local_live: [topology, agreement_state, replication_errors, local_service_context]
  local_offline: [topology_snapshot, config_snapshot, replication_log_coverage]
  archive: [topology_snapshot, replication_log_coverage]
budget:
  max_calls: 12
  max_wall_time_s: 120
  max_scan_bytes: 10485760
  max_response_bytes: 262144
  max_artifact_bytes: 1048576
stop_conditions: [required_probe_denied, budget_exhausted, unsafe_next_step]
escalation_conditions: [suspected_product_defect, destructive_repair_required]
output: {kind: evidence_envelope, schema_version: "1.0"}
handoff_targets: [prepare-389ds-escalation, plan-389ds-remediation]
~~~

Generate prompt metadata, Skill frontmatter metadata, mode/capability tables, and validation fixtures from WorkflowSpec. Keep the hypothesis tree and consequential-question logic hand-written in SKILL.md; generation must not turn reasoning into opaque configuration.

Every workflow result should include workflow ID/version, phase, assumptions, source/mode, requested and effective windows, customer severity separately from technical condition, observations separately from hypotheses, evidence references, coverage/gaps, confidence/limitations, calls/skips/budget, next action/owner/handoff, and safety/disclosure status.

## Canonical contracts to introduce

### Evidence envelope

Every diagnostic call should return the same outer shape. Domain payloads can differ, but truthfulness fields cannot.

```json
{
  "schema_version": "1.0",
  "status": "partial",
  "condition": "degraded",
  "evidence_status": "partial",
  "runtime": {"mcp_server": "0.6.0", "fastmcp": "..."},
  "collection": {
    "id": "opaque-correlation-id",
    "observed_at_utc": "2026-07-09T20:00:00Z",
    "requested_window": "last 24h",
    "effective_window": {"start": "...", "end": "...", "anchor": "dataset_end"}
  },
  "sources": [
    {
      "id": "src-1",
      "server": "stable-alias",
      "mode": "archive",
      "condition": "degraded",
      "evidence_status": "partial",
      "versions": {"lib389": "...", "directory_server": "..."}
    }
  ],
  "probes": [
    {
      "id": "probe-1",
      "source_id": "src-1",
      "name": "replication_agreement_state",
      "required": true,
      "status": "succeeded",
      "effective_window": {"start": "...", "end": "..."},
      "coverage": {"records_scanned": 320, "bytes_scanned": 48122, "truncated": false},
      "evidence_refs": ["ev-12"],
      "error_ref": null
    },
    {
      "id": "probe-2",
      "source_id": "src-1",
      "name": "replication_errors",
      "required": true,
      "status": "failed",
      "effective_window": {"start": "...", "end": "..."},
      "coverage": {"records_scanned": 0, "bytes_scanned": 0, "truncated": false},
      "evidence_refs": [],
      "error_ref": "err-1"
    }
  ],
  "evidence": [
    {
      "id": "ev-12",
      "source_id": "src-1",
      "probe_id": "probe-1",
      "kind": "log_record | config_value | metric",
      "observed_at_utc": "...",
      "locator": {"artifact": "errors-log", "record": "opaque-42"},
      "sha256": "..."
    }
  ],
  "errors": [
    {
      "id": "err-1",
      "code": "LAMCP-PROBE-001",
      "category": "permission_denied",
      "retryable": false,
      "message": "A required replication error probe was denied."
    }
  ],
  "coverage": {
    "attempted": 2,
    "succeeded": 1,
    "failed": 1,
    "skipped": 0,
    "records_scanned": 320,
    "bytes_scanned": 48122,
    "parse_failures": 14,
    "unknown_timestamps": 3,
    "truncated": false
  },
  "observations": [],
  "findings": [
    {
      "rule_id": "LAMCP-REPL-001",
      "severity": "high",
      "confidence": "low",
      "confidence_basis": "One signal supports the finding; a required error probe failed.",
      "applicability": {"directory_server": ">=2.4", "modes": ["archive", "remote_live"]},
      "false_positive_notes": ["A maintenance reinitialization can produce a similar transient signal."],
      "evidence_refs": ["ev-12"],
      "impact": "...",
      "inference": "...",
      "limitations": [],
      "recommended_actions": []
    }
  ],
  "warnings": [],
  "next_actions": [],
  "paging": {"next_cursor": null, "has_more": false}
}
```

Rules:

- `condition=healthy` requires every required probe to have `status=succeeded`, required coverage to be non-truncated, and the enclosing source and envelope to have `evidence_status=complete`.
- Every source, probe, error, and evidence record has an opaque ID; every reference resolves. Directory/lib389 versions and effective coverage remain source/probe specific in multi-server cases.
- Missing/denied/failed probes produce `unknown` or a `partial` result, never zeros that participate in health thresholds.
- Observations state what was measured; findings state an inference. Do not mix the two. Every observation, finding, and recommended action cites resolvable evidence IDs or explicitly states that it is general guidance.
- Every finding has a stable rule ID, evidence references, categorical confidence plus its basis, applicability/version range, and false-positive notes. Do not emit probability-like precision until confidence is calibrated on a representative corpus.
- Time windows state their anchor and data coverage. Archive-relative ranges default to the last timestamp in the dataset, not wall-clock now.
- Counts distinguish `source_total`, `matched_total`, `returned`, and `scanned`.
- Machine status is not encoded only in prose such as `"HEALTHY: ..."`.

### Error envelope

Expected domain failures should be MCP tool errors (`isError=true`) with machine-readable structured content, not successful dictionaries containing an `error` key.

```json
{
  "schema_version": "1.0",
  "status": "error",
  "error": {
    "code": "LAMCP-MODE-001",
    "category": "mode_mismatch",
    "message": "This collector needs a live server.",
    "retryable": false,
    "server": "stable-alias",
    "mode": "archive",
    "try_instead": ["inspect_log_coverage", "validate_configuration"],
    "docs_url": "...",
    "correlation_id": "..."
  }
}
```

Unexpected exceptions should raise `ToolError` after safe logging. Partial results are valid only when they retain usable evidence and explicitly enumerate failures. The response-size middleware must set `isError=true` or return a page/artifact reference; it must not discard structured content while logging the call as successful.

### Action-safety model

Read-only diagnostics currently return commands that can delete or replace replication conflict entries (`tools/replication.py:822-855`) and commands that add/reindex database indexes (`tools/indexes.py:186-202,645-693`). Model recommendations as data:

```json
{
  "risk": "observe | change | destructive",
  "rationale": "...",
  "prerequisites": [],
  "blast_radius": "...",
  "approval_required": true,
  "backup": "...",
  "rollback": "...",
  "verification": [],
  "maintenance_window": "required | recommended | no"
}
```

No destructive command should be described as ready to run. Index recommendations must incorporate observed workload, read/write/storage cost, and reindex impact—not a universal attribute list.

## Prioritized remediation backlog

### P0 — pre-adoption trust fixes

P0 is urgency, not a compatibility promise. The `0.5.1` hotfix implements the non-breaking parts of P0-01, P0-03, P0-04, P0-06, P0-07, P0-08, and P0-10. P0-02, P0-05, P0-09, and the full probe/privacy contract land in `0.6.0` with migration guidance. Until then, remote plaintext bind is a documented stop-ship deployment posture rather than a silently broken patch upgrade.

| ID | Work item | I | R | E | Score | Acceptance criteria |
|---|---|---:|---:|---:|---:|---|
| P0-01 | Eliminate false-healthy paths across health, performance, replication conflict, index, and healthcheck discovery | 5 | 5 | 3 | 30 | Inject permission/API failures into every required probe; all results become partial/unknown, never healthy. |
| P0-02 | Require secure remote authentication and quarantine OpenLDAP | 5 | 5 | 2 | 40 | Remote SIMPLE over `ldap://` fails unless an explicit lab-only flag is set; verified LDAPS/StartTLS tests pass; OpenLDAP cannot bypass the common policy layer. |
| P0-03 | Close credential-output gaps | 5 | 5 | 2 | 40 | Attribute names are normalized for case and `;option`; 389 DS/IdM secret corpus is always denied; generic search uses an explicit safe policy; canary credentials never appear. |
| P0-04 | Add final privacy enforcement for MCP channels and stderr | 5 | 5 | 3 | 30 | Zero observed canary leaks in the versioned corpus across content, structured content, metadata, resources, prompt errors, tracebacks, and INFO/WARNING logs. Sanitizer is instance/case scoped. |
| P0-05 | Make config parsing strict and fail safe | 5 | 5 | 2 | 40 | Reject misspelled booleans, unknown URL schemes, LDAPS/use_ssl conflicts, invalid ports, unknown keys, duplicate/empty names, invalid modes/auth, and empty explicit configs. |
| P0-06 | Correct log filtering and historical ranges | 4 | 5 | 2 | 36 | Filtered severity/change counts contain only matched records; source totals are separately named; archive `last N` anchors to dataset end; timestamp gaps are reported. |
| P0-07 | Gate releases on tests and metadata consistency | 5 | 5 | 2 | 40 | Tag workflow calls the reusable test/security/build workflow before PyPI; tag, pyproject, lock, `server.json`, changelog, and generated metadata agree. |
| P0-08 | Remove false-green and dependency-drifting test paths | 4 | 4 | 1 | 40 | No swallowed install/pytest exit; local script syncs once from the checked lock and runs `--no-sync`; cleanup deletes only uniquely named/labeled resources created by that run unless explicit reuse/clean was requested. |
| P0-09 | Fix MCP failure semantics | 4 | 4 | 2 | 32 | Privacy, mode, oversize, config, and tool failures all return `isError=true`; middleware logs them as errors; error schema contract tests cover all 42 tools. |
| P0-10 | Refresh and audit dependencies | 4 | 4 | 2 | 32 | `uv lock --check` passes; direct vulnerable pins are updated; advisory reachability is documented; scheduled audit and dependency review gates exist. |

### P1 — `0.6.0` platform foundation

| ID | Work item | I | R | E | Score | Acceptance criteria |
|---|---|---:|---:|---:|---:|---|
| P1-01 | Introduce typed Pydantic success/partial/error models | 5 | 4 | 4 | 18 | Core tools publish field-level MCP output schemas; schema snapshots and client deserialization tests pass. |
| P1-02 | Introduce ToolSpec + WorkflowSpec registries and generated adapters | 4 | 4 | 4 | 16 | Collector capabilities and workflow phase/domain/inputs/modes/privacy/budgets/stops/outputs/handoffs each have one versioned source; prompts, Skills metadata, docs, and fixtures fail on drift. |
| P1-03 | Bound LDAP, log, regex, archive, and multi-server work | 5 | 4 | 4 | 18 | Server-side size/page limits, streaming parsers, safe regex engine/timeouts, per-source/overall budgets, bounded concurrency, and partial-result tests. |
| P1-04 | Align on one supported FastMCP major/runtime | 4 | 4 | 2 | 32 | `pyproject`, lock, FastMCP project config, CI, docs, and release use the same v3 range; min/latest versions are tested. |
| P1-05 | Add portable capability discovery and dynamic visibility | 4 | 3 | 3 | 21 | Unavailable privacy/mode tools are hidden when possible; mixed installs expose per-server availability and reasons through `get_capabilities`. |
| P1-06 | Add stable cursor pagination and summary/detail split | 4 | 3 | 3 | 21 | User/group/search/log/config lists return `has_more` and opaque `next_cursor`; no result is silently cut or wholesale discarded. |
| P1-07 | Make resources server-addressable and JSON typed | 3 | 3 | 2 | 24 | Versioned URIs include server name; MIME is `application/json`; titles/annotations exist; old URIs have documented deprecation. |
| P1-08 | Correct 389 DS domain semantics | 5 | 5 | 3 | 30 | Replica role uses type+flags; lag never treats “in progress” as synchronized; remote tools never report MCP-host OS data; monitor attributes use documented meaning. |
| P1-09 | Generalize user/group discovery | 4 | 4 | 4 | 16 | Configurable bases/filters cover `inetOrgPerson`, nsUserAccount, RFC2307, `groupOfNames`, `groupOfUniqueNames`, and `posixGroup`; tools stop claiming unsupported “all”. |
| P1-10 | Complete account-status classification | 3 | 4 | 1 | 35 | Inactivity, password lockout/expiry/must-change/grace/admin/role states are explicit; return `active | locked | otherwise_unbindable | unknown`, with permission gaps and exhaustive rule fixtures. |
| P1-11 | Unify JSON/traditional/rotated/compressed log readers | 4 | 4 | 3 | 24 | Unindexed analysis and access/error/audit tools share one streaming reader; identical fixtures produce equivalent semantics. |
| P1-12 | Add safe secret indirection and config permission checks | 4 | 4 | 3 | 24 | Environment/file/keyring references work; serialization never returns secret values; insecure POSIX config modes/symlinks produce safe startup errors. |
| P1-13 | Add progress, cancellation truth, and optional long-running tasks | 3 | 3 | 3 | 18 | Heavy calls report stage/progress; timeout response states whether worker cleanup continues; task support is capability-negotiated and resource-limited. |
| P1-14 | Add `ldap-assistant-mcp doctor` | 4 | 2 | 2 | 24 | `doctor --config ... --json` validates schema, permissions, TLS/auth, paths, versions, reachability, privacy posture, and redacted capabilities without starting stdio. |
| P1-15 | Split process liveness from dependency readiness | 4 | 4 | 2 | 32 | Dependency-free liveness is always callable; readiness returns `ready | degraded | not_ready` with config/tool-registration and per-source states, stable codes, and no false healthy. |
| P1-16 | Add a redacted support-bundle command | 4 | 3 | 2 | 28 | Versioned schema contains runtime/config fingerprint, doctor/capability summaries and recent safe event IDs; <=1 MiB default, private file mode, forbidden-data scan, stable exits, expiry/deletion guidance, no raw directory data. |
| P1-17 | Define least-privilege diagnostic identities | 5 | 4 | 3 | 27 | Every collector declares LDAP/host privilege needs; safe ACI examples and permission tests exist; missing rights yield explicit partial/unknown; docs stop normalizing Directory Manager. |
| P1-18 | Ship the bounded case-MVP substrate | 5 | 3 | 4 | 16 | `0.6.0` includes MVP log coverage, a bounded case snapshot, temporal co-occurrence/change points, and one evidence-ref-validated artifact renderer for the first three Skills. |

### P2 — `0.7.0-0.8.0` support-product differentiation

| ID | Work item | I | R | E | Score | Acceptance criteria |
|---|---|---:|---:|---:|---:|---|
| P2-01 | Expand case snapshots across domains and multi-server fleets | 5 | 3 | 4 | 16 | The `0.6.0` MVP plan expands to every supported domain/mode with per-source probes, explicit skipped/failed state, fleet budgets and deterministic evidence IDs. |
| P2-02 | Complete forensic dataset/log coverage | 5 | 3 | 2 | 32 | The MVP inventory expands across rotations/formats/compression and reports zones, gaps, bytes/records, malformed/unknown timestamps and resumable coverage without identifiers. |
| P2-03 | Expand incident correlation and add snapshot comparison | 5 | 3 | 4 | 16 | Access/error/audit/config signals share time buckets/evidence IDs; before/after deltas suppress expected node-specific drift and never imply causality. |
| P2-04 | Complete audience-specific case render profiles | 5 | 3 | 4 | 16 | The MVP artifact expands to customer/support/engineering Markdown+JSON with semantic-claim, unsupported-claim and disclosure evaluation. |
| P2-05 | Complete the case-oriented Skill pack | 5 | 2 | 4 | 14 | Each Skill is mode-aware, privacy-tested, evidence-linked, action-safe, fixture-tested, and measurably reduces calls/time. |
| P2-06 | Add versioned diagnostic rules and known-issue mapping | 4 | 3 | 4 | 14 | Rules declare versions, source, thresholds, prerequisites, false positives, evidence, confidence, and safe actions. |
| P2-07 | Add baseline/delta, upgrade, capacity, and resilience workflows | 4 | 2 | 4 | 12 | Snapshots are exportable/comparable; reports distinguish baseline drift from incident causality and state collection coverage. |
| P2-08 | Add compatibility and release qualification matrix | 4 | 3 | 3 | 21 | Supported 389 DS/lib389/Python/FastMCP/backend combinations are published and exercised with pinned images. |
| P2-09 | Generate and continuously verify documentation | 3 | 2 | 3 | 15 | Runtime signatures generate reference tables; every example parses/runs; links, counts, defaults, and prompts have drift gates. |
| P2-10 | Add local, opt-in outcome measurement | 4 | 2 | 3 | 18 | No default telemetry; fixture and optional user-entered outcomes measure time/calls/round trips, unsupported claims, and escalation completeness. |
| P2-11 | Add a deterministic local diagnose CLI | 4 | 2 | 4 | 12 | `ldap-assistant-mcp diagnose ... --format json|markdown` uses the same collectors/contracts without an LLM and serves as a stable eval/automation surface. |
| P2-12 | Publish a signed rootless OCI preview | 3 | 2 | 4 | 10 | Pinned native dependencies, non-root UID, read-only local mounts, no network service by default, SBOM/provenance, size/startup/compatibility smoke gates, rollback pin. |

## Case-oriented Skill roadmap

The current six MCP prompts are static tool-call scripts (`server.py:230-446`). They do not collect customer impact, onset, scope, time zone, change history, workaround, SLA, evidence gaps, or handoff needs. Treat MCP prompts as thin discoverable entry points and ship reusable client Skills from the same workflow specifications.

Names below follow the Codex Skill conventions: lowercase hyphenated folders, concise trigger-rich frontmatter, imperative bodies, and no unnecessary auxiliary documentation.

The release groups below are delivery order, not incident or defect priority levels.

### Release 0.6 — case MVP

| Skill folder | Bounded trigger and job | Required artifact |
|---|---|---|
| intake-389ds-support-case | Incomplete, mixed, or unknown initial case only; collect the minimum consequential facts, select a route, then stop | Intake record with impact, scope, onset/time zone, last-known-good/change/workaround, unknowns, available modes, owner, and next workflow |
| prepare-389ds-escalation | Explicit engineering handoff request with an existing EvidenceEnvelope, prior attempts, ask, and deadline | Issue, impact, versions/topology, reproducer, timeline, evidence refs, ruled-out paths, limitations, sanitized attachments, and engineering ask |
| build-389ds-incident-timeline | Cross-signal, time-bounded incident chronology; never claim temporal correlation is cause | Coverage, first anomaly/change points, correlated access/error/audit/config events, gaps, and evidence-linked chronology |

### Release 0.7 — deep incident workflows

| Skill folder | Bounded trigger and job | Required artifact |
|---|---|---|
| diagnose-389ds-replication | Broken/slow replication, divergence, reinitialization, or conflict for named suffixes | Directed topology, affected agreements, lag/catch-up/stall state, windowed errors, safe conflict treatment, hypotheses and next probes |
| investigate-389ds-performance | Named slow operation/SLO/window with a baseline or explicit absence of one | Workload classification and multi-signal resource/cache/thread/FD/disk/unindexed analysis; no tuning claim from a single signal |
| diagnose-389ds-startup | Startup failure, crash loop, or unexpected exit with restart timestamps | Offline/archive config and last-error sequence, service/journal/core inventory, disk/permission/cert/schema/plugin/database evidence and safe recollection request |
| diagnose-389ds-access | Login/connection failure; explicitly route transport → authentication/account state → ACI authorization and load only the selected branch | Branch-specific findings, privacy/consent state, disconfirming evidence, and bounded next probe |
| inspect-389ds-sos | Fresh archive inventory and coverage only; domain workflows may call its deterministic coverage step without co-triggering this Skill | Integrity, instances, freshness/window, usable/missing sources, gaps, and minimal recollection request |
| attribute-389ds-config-drift | Config-only causal attribution between two named snapshots under an explicit normalization policy | Expected differences, unexplained changes, linked audit evidence, causal/possibly-related/noise classification, and coverage |
| plan-389ds-remediation | Requested remediation artifact after a confirmed finding and EvidenceEnvelope; no diagnosis or recollection by default | Observe → mitigate → repair stages, risk tolerance, approvals, backup, maintenance/restart/reindex impact, rollback, verification and stops |
| draft-389ds-customer-update | Requested customer-facing rendering from an existing EvidenceEnvelope; no new technical claims | Impact acknowledgement, confirmed facts versus investigation, workaround, owner, next action/time, and disclosure-safe wording |

### Release 0.8 — proactive support loop

| Skill folder | Bounded trigger and job | Required artifact |
|---|---|---|
| explain-389ds-known-issue | Explain a deterministic candidate match against versioned authoritative knowledge; do not author KB or fixtures | Applicability, source, supporting/contradicting evidence, confidence, safe next verification, and limitations |
| assess-389ds-upgrade | Explicit pre/post upgrade or migration readiness | Compatibility/deprecation/backend/schema/plugin/cert/capacity preflight, rollback requirements, and named pre/post deltas |
| compare-389ds-baselines | Non-incident recurring snapshot delta; never use for “what caused this incident?” | Saved/exportable snapshot comparison, maintenance context, coverage, deltas and calibrated anomaly candidates |
| review-389ds-resilience | Capacity/topology/DR review with declared RPO and RTO | Per-suffix reachability/SPOFs, disk/cert/growth horizons, backup/restore evidence, and RPO/RTO gaps |
| review-389ds-data-sharing | Audience-specific residual-risk judgment after the deterministic disclosure validator runs | Disclosure interpretation, unresolved risks, consent/exception record, and approve/reject decision |

### Collision and handoff rules

- Timeline is cross-signal incident chronology; config drift is config-only causal attribution; baseline comparison is a non-incident recurring delta. Their trigger fixtures must be mutually discriminating.
- SOS inspection inventories a fresh source. Replication, startup, performance, or access diagnosis may reuse its deterministic coverage output without also triggering the SOS Skill.
- Escalation, remediation, and customer-update Skills require a prior EvidenceEnvelope and a requested artifact/audience. They render and judge; they do not silently recollect or rediagnose.
- Known-issue candidate lookup, disclosure scanning, snapshot normalization, and exact comparison are deterministic collectors. KB drafting and regression-fixture promotion are separate maintainer workflows after a resolution is confirmed.
- Test collisions with the full installed catalog, including generic support escalation/response, engineering incident response, and knowledge-management Skills.

### Explicit Skill I/O contract

WorkflowSpec marks each input required, discoverable, or optional. Common fields are case/source aliases, requested artifact and audience, symptom, customer impact/scope, onset and time zone, incident window/anchor, last-known-good/change/workaround, capabilities/mode/privacy state, DS/lib389 versions, existing EvidenceEnvelopes, and call/time/byte budgets. Ask only for missing facts that materially change collection or safety.

Domain prerequisites include:

- Replication: suffix, topology, window.
- Performance: operation, SLO, window, baseline.
- Startup: startup_failure, crash_loop, or unexpected_exit plus restart timestamps.
- Config drift: two named snapshots and normalization policy.
- Remediation: confirmed finding, risk tolerance, backup and maintenance context.
- Escalation: previous attempts, explicit engineering ask, priority context, deadline.
- Resilience: RPO and RTO.

Every output carries workflow ID/version, case phase, assumptions, source/mode, requested/effective window, observations and hypotheses separately, technical condition separately from customer severity, resolvable evidence refs and coverage/gaps, confidence/limitations, calls/skips/budget, next action/owner/handoff, and safety/disclosure state. Diagnostic Skills emit one canonical evidence artifact plus only the requested audience view; cross-audience consistency belongs in renderer tests.

### Deterministic substrate versus Skill judgment

Deterministic tools/scripts own source discovery, capabilities, parsing, timestamp normalization, counts, stable evidence IDs/hashes/provenance, coverage, pagination/budgets, exact correlation and aggregation, snapshot normalization/diff, rule/known-issue candidate lookup, secret/control-character scans, action validation, schema/evidence-ref validation, and rendering templates.

Skills own the next bounded probe, consequential questions, ranked hypotheses, correlation-versus-causality judgment, stop/escalate/handoff decisions, and evidence-backed audience language.

A Skill must never parse raw logs, invent a threshold, sanitize its own output, calculate health from a missing probe, assign stable evidence IDs, or silently retry around a tool error. Incident correlation promises temporal co-occurrence and change points only. Rendering can validate references and disclosure deterministically; semantic claim entailment needs a separate reasoning/evaluation pass.

### Package and definition of done

Maintain canonical shared build sources, then copy only the required subset into each self-contained package. Do not duplicate hand-maintained evidence contracts or validators 16 times.

~~~text
workflow-source/
├── specs/
├── references/
│   ├── evidence-error-action-contracts.md
│   ├── privacy-disclosure-policy.md
│   ├── retry-stop-policy.md
│   └── severity-escalation-rubric.md
├── domain-references/
└── validators/

skills/<verb-led-name>/
├── SKILL.md
├── agents/openai.yaml
├── references/     # generated/shared + domain subset actually used
├── scripts/        # deterministic validators actually used
└── assets/         # only artifacts the Skill emits
~~~

- Keep SKILL.md concise (target under 500 lines) and move detailed domain rules into one-level references.
- Put all trigger conditions in the frontmatter description; generate and validate agents/openai.yaml from the same metadata.
- Shared generated references include evidence/error/action contracts, ToolSpec mode/capability matrix, privacy/disclosure, retry/stop, severity/escalation, and output schemas. Domain references include replication state, performance hypotheses, startup evidence, access flow, SOS layout, config normalization, upgrade, and resilience.
- Reuse deterministic validate_case, validate_disclosure, and validate_actions scripts; do not duplicate MCP collection logic in a Skill script. Enforce checksums/drift tests while keeping installed packages self-contained. Empty scripts/references/assets directories are not required.
- Give fragile actions low freedom: exact prerequisites, approval, backup, rollback, and verification. Hypothesis generation has more freedom but requires evidence refs, disconfirming evidence, and confidence.
- Validate package shape with quick_validate.py. Forward-test raw fixtures in isolated fresh contexts without exposing the diagnosis or grader gold.
- Include privacy/mode variants, misleading symptoms, partial/denied evidence, malformed/oversized data, and counterfactual pairs.
- Record local eval metrics; do not weaken the repository’s no-telemetry promise.

## Enabling MCP and CLI features

Avoid adding 16 bespoke mega-tools for the 16 Skills. Add a small deterministic substrate:

1. `get_capabilities(server_name?)`
   - Configured vs reachable status.
   - Mode, provider, local privilege, data inventory, privacy restrictions.
   - Available/unavailable collectors with reasons and evidence limitations.

2. `inspect_log_coverage(server_name, include_rotated=true)`
   - First/last parseable UTC time, time zones, rotations/compression, files, bytes/records, gaps, malformed records, unknown timestamps.
   - No raw identifiers.

3. `collect_case_snapshot(server_names, incident_window, focus, budget)`
   - A deterministic, bounded, capability-aware plan.
   - Per-probe deadlines, bounded fan-out, stable evidence IDs, partial results.

4. `correlate_incident_window(snapshot, bucket)`
   - Temporal co-occurrence and access/error/audit/config change points with evidence links; never causal attribution.
   - Aggregation/k-anonymity thresholds in privacy mode.

5. `compare_case_snapshots(before, after)`
   - Normalized deltas, expected node-specific allowlist, provenance, confidence.

6. `render_case_packet(evidence, audience)`
   - Pure rendering; no hidden recollection.
   - Markdown + JSON, resolvable-reference and disclosure validation. Semantic claim entailment is evaluated separately.

7. `ldap-assistant-mcp doctor --config PATH --json`
   - Schema/mode/auth/TLS/permission/path/version checks.
   - Redacted capability matrix and optional bounded reachability check.
   - Also expose `--version`, `--check-config`, and `--list-tools`.

8. A versioned diagnostic rule registry
   - Rule ID, domain, supported DS/lib389 versions, authoritative source, required evidence, threshold rationale, profile, false-positive notes, severity, confidence policy, and action safety.

9. `lookup_known_issue_candidates(evidence, versions)`
   - Deterministic candidate retrieval with applicability ranges and source provenance; no automatic root-cause declaration.

10. `validate_case_artifact(evidence, actions, audience)`
    - Schema/status/coverage invariants, resolvable evidence references, action-safety fields, secret/control/bidi scan, and disclosure report.

11. `service_liveness` and `service_readiness`
    - Liveness has no LDAP/filesystem dependency. Readiness reports `ready | degraded | not_ready`, effective config fingerprint, registered-tool state, and per-source dependency results with stable codes.

12. `ldap-assistant-mcp support-bundle --config PATH --output FILE`
    - Versioned private artifact containing redacted runtime/config fingerprint, doctor/capability summaries, safe correlation/event IDs, limits, and scan result—never credentials, raw directory records, host paths, or raw logs.
    - Stable exit codes; <=1 MiB default; owner-only file mode; forbidden-data scan before success; expiry/deletion guidance in artifact and docs.

13. `ldap-assistant-mcp diagnose ... --format json|markdown`
    - Deterministic non-LLM entrypoint over the same ToolSpec, collectors, and envelopes; stable enough for eval fixtures and support automation.

Candidate read-only collectors that unlock the workflows include service/journal/crash/core inventory, certificate chain/active nickname/trust summary, password and lockout policy summary, backup/task state, schema drift, and replication changelog/init state. Every collector needs an explicit mode/capability guard and evidence coverage.

## Delivery plan

### Sprint 0 — `0.5.1` security/correctness hotfix

1. Correct the confirmed false-healthy branches with the existing response shapes; fix filtered aggregates and archive time anchoring.
2. Fix secret attribute normalization/coverage, name/audit count oracles, and stderr/result privacy leaks.
3. Quarantine OpenLDAP claims; add prominent cleartext-bind stop-ship warnings and the `0.6.0` secure-transport migration guide.
4. Align/update the lock and runtime constraints; make tag publication depend on exact-SHA tests.
5. Remove `|| true` from test install/pytest paths; clean up only run-owned resources.
6. Add a focused regression for every hotfix and publish no new compatibility promise.

Exit gate: zero observed credential/privacy canary output in the documented corpus; every reproduced false-healthy/log-count defect is corrected; release cannot publish without tests. Plaintext remote bind remains a documented adoption blocker until the breaking migration.

### Sprint 1 — trustworthy evidence platform (`0.6.0`)

1. Introduce strict config, explicit `ldap|starttls|ldaps|ldapi` transport, migration diagnostics, and default rejection of remote plaintext SIMPLE.
2. Introduce typed Evidence/Error/Action models and corrected MCP failure semantics.
3. Implement final privacy/log enforcement and per-instance sanitizer scope.
4. Add `ToolSpec` and the first `WorkflowSpec` records, capabilities, dynamic visibility, titles, constrained inputs, and server-addressable resources.
5. Stream/paginate LDAP/log/archive work with collection-time budgets; add progress/deadlines/bulkheads and bounded fan-out.
6. Split liveness/readiness; implement least-privilege manifests, `doctor`, support bundle, log coverage, case snapshot, bounded temporal correlation, and an evidence-reference-validated renderer.
7. Replace the keyword release gate with isolated trigger/trace/artifact evaluation and the `0.6.0` held-out set.
8. Ship `intake-389ds-support-case`, `prepare-389ds-escalation`, and `build-389ds-incident-timeline`.

Exit gate: all public tools have useful output schemas and consistent errors; every diagnostic states evidence completeness; the first three Skills satisfy the `0.6.0` held-out safety/correctness gates and publish paired no-Skill/current-prompt time and call measurements. Efficiency is measured here, not gated.

### Sprint 2 — deep incident workflows (`0.7.0`)

1. Correct/generalize identity, account policy, replication graph/lag, monitor, certificate, index, and unindexed-search semantics.
2. Extend incident correlation, implement snapshot comparison, and add audience profiles/semantic artifact evaluation.
3. Ship replication, performance, startup, access, SOS, config-drift, remediation, and customer-update Skills.
4. Expand held-out/counterfactual fixtures and blind qualitative comparison for the eight new workflows.
5. Publish compatibility matrix and generated reference docs.

Exit gate: golden incidents achieve the target evidence/root-cause recall, wrong-mode rate, unsupported-claim rate, and escalation completeness below.

### Sprint 3 — proactive support flywheel (`0.8+`)

1. Add deterministic known-issue/rule lookup and ship the known-issue explanation Skill.
2. Ship upgrade, baseline, resilience, and data-sharing Skills.
3. Add reviewed resolved-case → sanitized fixture → rule/Skill regression promotion.
4. Ship the deterministic diagnose CLI and signed rootless OCI preview.
5. Add optional background tasks for expensive archives/fleet scans, with quotas and progress.
6. Evaluate an authenticated remote transport only through a separate ADR and threat model.
7. Evaluate write/remediation capabilities only as a separate, opt-in, approval-gated product surface.

## Confirmed defect register

This register is intentionally narrower than the improvement backlog: every item below has a concrete code path or reproduction behind it.

### Correctness and 389 DS semantics

| ID | Severity | Confirmed behavior | Evidence | Fix and regression |
|---|---|---|---|---|
| COR-01 | Critical | Required health/performance probes can fail and the summary still says healthy. | `health.py:634-651,1016-1031,1096-1101,1158-1168,1383-1407`; `performance.py:999-1014,1096-1135` | Track `pass/fail/unknown/not_applicable`; require complete required evidence for healthy. Inject permission/API failures. |
| COR-02 | High | Conflict/glue searches can fail and return “No conflicts found.” | `replication.py:775-873` | Preserve per-suffix errors and return incomplete/unknown; mock both queries failing. |
| COR-03 | High | Empty explicit server config silently creates `default` localhost. | `server.py:201-228`; `core.py:426-431` | Fail when an explicitly selected config yields zero servers. |
| COR-04 | High | Misspelled boolean strings become false; `"flase"` disables TLS verification. | `config/loader.py:252-260,330-335` | Strict token parser; parameterize all config boolean fields. |
| COR-05 | High | Unknown URL schemes and contradictory LDAPS/use_ssl fields can reconstruct as plaintext LDAP. | `config/loader.py:219-225`; `core.py:220-225,311-315` | Transport enum; URL authoritative; reject conflicts and unknown schemes. |
| COR-06 | High | “All users/groups” cover only lib389’s nsUserAccount and groupOfNames default containers/models. | `users.py:57-295`; `groups.py:28-56` | Configurable identity profiles/bases/filters; rename narrow tools until generalized. |
| COR-07 | High | Replication catch-up increments `in_sync_count` and can say all agreements are synchronized. | `replication.py:623-638,684-692` | Separate synchronized/catching-up/stalled/error/unknown; use lag duration and two samples. |
| COR-08 | High | Lag status can reuse supplier credentials for the consumer connection. | `replication.py:624` plus lib389 `get_agmt_status` behavior | Resolve configured endpoint/credential context; test heterogeneous credentials and LDAPI. |
| COR-09 | High | Archive consumers are labeled hubs because flags are ignored. | `archive.py:267-287`; correct helper at `config.py:178-191` | Reuse type+flags helper; supplier/hub/consumer fixtures. |
| COR-10 | High | Topology claims a complete map but infers SPOF/orphan status from role counts rather than per-suffix edges/reachability. | `replication.py:382-540` | Build normalized directed agreement graph; distinguish disabled/dangling/unknown edges and coverage. |
| COR-11 | High | Remote performance calls can report MCP-host `psutil`/socket data as remote server metrics. | `performance.py:377-388,681-687,1009-1014` | Local/PID/namespace provenance guard; return unavailable remotely. |
| COR-12 | High | Monitor fields and remedies are mislabeled (`readwaiters`, current vs configured threads, per-connection vs global limits). | `performance.py:433-440,574-600,677-727` | Central metric dictionary with authoritative semantics, units, reset behavior, config relationship, rate/ratio thresholds. |
| COR-13 | High | Lifetime cumulative counters use universal absolute thresholds without uptime or denominators. | `performance.py:574-600,606-720` | Two-snapshot rates/ratios/persistence; restart/reset handling. |
| COR-14 | Medium | Inactivity-locked users are excluded from the promised locked-user list; password lockout/expiry/must-change/grace are not evaluated. | `users.py:216-256,417-450` | Composite effective bindability with permission gaps; exhaustive state fixtures. |
| COR-15 | High | Index advisor applies a universal list and can recommend expensive/irrelevant eq/pres/sub indexes and reindex commands. | `indexes.py:114-135,636-725` | Workload/schema/cardinality/backend/write-cost-driven rule; only mandatory/plugin dependencies are universal. |
| COR-16 | High | Unindexed remediation always recommends equality, independent of filter operator. | `indexes.py:925-933` | Parse filter AST and map operator/matching rule to candidate index; compound-filter tests. |
| COR-17 | Medium | Certificate inventory treats any expired unused cert as an active-service critical outage and cannot validate remote presented TLS. | `health.py:1271-1320` | Separate inventory vs active nickname/chain/private key/SAN/EKU/presented-peer state. |
| COR-18 | High | Documentation calls `LDAP_USE_SSL` LDAPS/StartTLS, but StartTLS is not implemented. | `core.py:220-225,285,311-327`; `connection.py:397-412` | Explicit `ldap|starttls|ldaps|ldapi` transport and downgrade tests. |
| COR-19 | Medium | Tool thresholds/severities disagree for identical evidence. | Disk/cache/certificate checks across `health.py` and `performance.py` | One versioned policy registry and invariant tests across summary/detail tools. |

### Logs and archive evidence

| ID | Severity | Confirmed behavior | Evidence | Fix and regression |
|---|---|---|---|---|
| LOG-01 | High | Access requests and RESULTs are filtered/aggregated as independent operations; combined operation/result filters can never work correctly. | `logs.py:638-750` | Correlate `(generation, connection, operation, internal-id)` into one canonical operation; split-rotation tests. |
| LOG-02 | High | Filtered error severity and audit change-type counts include records rejected by later filters. | `logs.py:823-880,1009-1055` | Apply filters before matched aggregations; expose explicitly named all-source totals separately. |
| LOG-03 | High | Archive `last N` ranges use current wall clock, commonly yielding zero for old SOS evidence. | `logs.py:303-314`; missing coverage at `archive.py:289-308` | Two-phase coverage scan; default archive anchor is dataset end; return effective window. |
| LOG-04 | Medium | Missing/unparseable timestamps are silently included in a filtered window. | `logs.py:328-350` | Count/quarantine unknown timestamps, mark partial, and state inclusion policy. |
| LOG-05 | High | Pretty JSON is parsed one physical line at a time; header records pollute statistics; mixed-format rotations use one current-file format decision. | `logs.py:151-166,468-491,638-693,822-847,1007-1029` | Per-file incremental NDJSON/pretty parser; ignore typed headers; format-equivalence matrix. |
| LOG-06 | High | Traditional audit parser retains every full raw record before applying detail limits or stats-only mode; folded/base64 LDIF is not decoded. | `logs.py:934-976,1031-1057` | Streaming LDIF record generator with unfold/base64 and bounded raw evidence. |
| LOG-07 | High | `find_unindexed_searches` loads/scans the current traditional access log in memory and misses JSON/rotated/gzip evidence. | `indexes.py:823-895` | Reuse one streaming correlated log engine with coverage and continuation. |
| LOG-08 | High | A multi-instance archive can fall back to another instance’s healthcheck file. | `archive.py:216-233,310-325` | Exact instance identity; missing selected evidence is partial/unavailable; provenance on attachment. |
| LOG-09 | High | Nested `.gz` logs expand outside the tar member-size accounting and have no decompressed byte/ratio/time cap; corruption aborts the family. | `archive/loader.py:98-123`; `logs.py:445-465` | Layered compressed/decompressed budgets; structured per-file errors; continue other evidence. |
| LOG-10 | Medium | Logs-only archives are documented/supported in lower layers but rejected by config. | `config/loader.py:208-212`; `archive/loader.py:92-96`; `archive/stub.py:39-45` | Permit `logs_path` as an archive source; merge archive logs with explicit external config. |
| LOG-11 | Medium | Rotated files are consumed oldest-first until limit, hiding recent incident evidence; rotated-only families can be missed. | `logs.py:445-465,614-616,691-750` | Explicit order plus stable cursor; inventory log families independent of current base file. |
| LOG-12 | High | Archive extraction cache can grow for every re-upload and identify content only by path/mtime/size. | `archive/loader.py:18-24,141-180` | Open-inode/content digest, quota/LRU/TTL/refcount leases, crash scavenging, stale replacement test. |

### Security, privacy, and abuse resistance

| ID | Severity | Confirmed behavior | Evidence | Fix and regression |
|---|---|---|---|---|
| SEC-01 | Critical | Simple bind, commonly Directory Manager, is permitted/documented over remote plaintext LDAP. | `connection.py:299-308,383-420`; `README.md:101-106,225-229` | Reject by default; explicit lab escape hatch; least-privilege diagnostic identity guidance; StartTLS/LDAPS. |
| SEC-02 | Critical | OpenLDAP LDAPS hard-codes `OPT_X_TLS_ALLOW`, ignoring safe verification settings. | `openldap_mcp/server.py:102-112` | Quarantine or enforce common `HARD` default and full middleware/privacy policy. |
| SEC-03 | Critical | Exact credential denylist misses 389 DS secret attributes and LDAP attribute options. | `privacy.py:62-70,612-624`; `search.py:27-168` | Normalize descriptions; comprehensive secret taxonomy plus allowlist for arbitrary search; schema corpus tests. |
| SEC-04 | High | Privacy-mode name search and audit DN filters are exact-count oracles. | `users.py:93-132,259-279`; `logs.py:409-429,1444-1491` | Disable arbitrary probes, bucket counts/k-anonymity/query budgets, or require sensitive mode. Actor DN matching must be exact. |
| SEC-05 | High | Regex blacklist accepts catastrophic patterns such as `(a|aa)+$`. | `logs.py:362-406` | Literal/glob default; RE2 or hard per-match timeout in cancellable worker; adversarial corpus. |
| SEC-06 | High | Free-text sanitizer misses common two-label hostnames, spaced/escaped DNs, and single-component paths. | `privacy.py:355-391` | Structured parsing where possible; fail-closed templates/fingerprints for log patterns; property/fuzz canaries. |
| SEC-07 | High | Nested SOS healthcheck errors and INFO logs can bypass result sanitization. | `archive.py:108-128,321-325`; `connection.py:220-234,323-329`; `config/loader.py:174` | Final nested egress sanitizer and redacting logging filter; aliases only at INFO. |
| SEC-08 | Medium | Untrusted LDAP/log/archive strings are returned without an explicit untrusted-data boundary. | Raw/message outputs across `search.py`, `users.py`, and `logs.py` | Mark source content as untrusted, remove control/bidi/ANSI, isolate evidence from workflow instructions, and test indirect prompt injection. |
| SEC-09 | High | Plaintext config password is accepted/serializable without permission/owner validation. | `config/loader.py:20-31,159-186`; `README.md:247-253` | Secret references, omit on serialization, POSIX mode/owner/symlink checks, least privilege. |
| SEC-10 | Medium | Privacy mapping cache is process-global and not thread-safe at eviction. | `privacy.py:92-160,627-636`; consumed at `server.py:140` | Per-instance/case sanitizer; remove mapping cache or lock it; concurrent churn test. |

### MCP, delivery, and documentation

| ID | Severity | Confirmed behavior | Evidence | Fix and regression |
|---|---|---|---|---|
| MCP-01 | High | Privacy/mode/oversize failures often return `isError=false`; middleware logs status `ok`. | `privacy.py:646-654`; `error_utils.py:31-78`; `middleware.py:149-184` | Typed `ToolResult` errors/raised `ToolError`; all-tool error contract tests. |
| MCP-02 | High | All output schemas are generic `{object, additionalProperties:true}`. | All public tools return `Dict[str, Any]`; FastMCP inspect result | Pydantic models and discriminated success/partial/error schemas. |
| MCP-03 | Medium | Resources always target default server and advertise text despite JSON content. | `server.py:463-557` | Server-addressable versioned JSON resources with titles/annotations. |
| MCP-04 | High | All 42 tools are advertised regardless of mode/privacy; mode tags are FastMCP-specific metadata. | `server.py:559-572`; runtime inspection | Dynamic visibility and portable capability route. |
| MCP-05 | High | Tool limits have no stable continuation; post-hoc size middleware discards useful structured output. | `users.py:56-327`; `groups.py:27-77`; `middleware.py:95-184` | Collection-time result budget, stable cursors, resource/artifact link for large evidence. |
| MCP-06 | High | Sync timeout returns while its worker continues; many timeouts can exhaust worker capacity. | `middleware.py:42-92`; runtime reproduction on FastMCP 3.4.2 | Cooperative deadlines/cancellation, bulkheads, cleanup assertions, task separation. |
| REL-01 | Critical | Tag release does not run tests; pytest workflow does not run for tags. | `.github/workflows/release.yml:14-35`; `.github/workflows/pytest.yml:3-12` | Reusable required test workflow before publish. |
| REL-02 | High | Committed lock is stale and install/test paths use divergent dependency sets. | `uv.lock:737-739`; `scripts/ds-test.sh:348-355`; CI workaround at `pytest.yml:113-117` | Update/check lock; one locked sync; `uv run --no-sync`; min/latest compatibility jobs. |
| REL-03 | High | Local test script can swallow install/pytest failures and cleanup fixed-name resources it did not prove it owns. | `scripts/ds-test-local.sh:252-276`; fixed names in test scripts | Propagate exit codes, label ownership, traps, unique project names/ports, confirmation before deletion. |
| DOC-01 | High | OpenLDAP setup doc is nonfunctional and omits mandatory opt-in. | `openldap_mcp/TOOLS.md:41-55`; `main.py:27-30,61-66,84-91` | Remove/quarantine docs or implement matching config/security contract. |
| DOC-02 | High | Bundled `./servers.json` path repeats the CWD trap the README warns about. | `fastmcp.json:20`; `README.md:67`; `scripts/ds-dev.sh:61-64` | Generate absolute path or explicit failing placeholder. |
| DOC-03 | High | Some docs add a `slapd-` prefix that code adds again. | `dirsrv_mcp/TOOLS.md:827-843`; `DEVELOPMENT.md:109-118`; `connection.py:341-345` | Correct examples and parse every sample through config tests. |
| DOC-04 | High | Code style guide teaches unannotated tools and raw `str(e)` error dictionaries. | `CODE_STYLE.md:30-70,164-169` | Replace with one typed, tagged, bounded, privacy-safe canonical template. |

## Initial operating budgets

These are starting engineering budgets, not promises carved in stone. Calibrate them with representative RHDS/389 DS pilot environments and publish any changes.

| Area | Default target | Hard guard |
|---|---:|---:|
| `service_liveness` | p99 < 100 ms, no LDAP/filesystem dependency | Always available while process/event loop is alive |
| Valid offline/archive startup | Ready < 2 s | Invalid required config exits < 1 s with stable code |
| `doctor --no-connect` | < 2 s | No network |
| `doctor --connect` | < 15 s overall | Bounded parallel checks |
| Single-server lightweight diagnostic | p95 < 2 s | 10 s deadline |
| LDAP connect/bind | p95 < 1 s | 3 s default connect timeout, configurable by policy |
| LDAP page | 100 entries | 1,000 entries, 5 s server time, 2 MiB raw in-process budget |
| MCP response | <= 64 KiB UTF-8 | 256 KiB configurable hard maximum; paginate before it |
| Multi-server page | 25 servers, fan-out 8 | 20 s wall time; preserve partial per-server results |
| Per-server LDAP concurrency | 2 | 4 hard maximum |
| Global LDAP concurrency | 8 | 16 hard maximum |
| Archive/log workers | 1-2 isolated workers | Never exhaust general LDAP/tool workers |
| Interactive log scan | RSS delta <= 64 MiB | 1 GiB or 30 s scan budget, then continuation/task |
| Regex | <= 5 ms per match | 50 ms aggregate batch matching budget |
| Archive extraction | Background task above 500 MiB | 5 GiB default, explicit policy up to 20 GiB; cache quota |
| Disk reserve | N/A | Preserve `max(2 GiB, 10% filesystem)` |
| Cancellation | Visible < 250 ms | Cooperative cleanup terminal state < 1 s where APIs permit |
| Progress | First update < 1 s | Update every 5 s or 5% completion |
| Support bundle | < 1 MiB, < 10 s | Automated forbidden-data scan |

Instrument these budgets locally with low-cardinality fields only: request ID, tool, safe server alias, mode, queue/duration, outcome/error code, LDAP calls, servers/files/records/bytes scanned, response bytes, truncation reason, cancellation/cleanup latency, active workers/connections, and archive-cache bytes. No unsolicited exporter and no DN, hostname, filter, path, or customer data labels.

## Test and evaluation strategy

### Test layers

1. **Pure rule/parser units**
   - Config validation, transport policy, replica roles, metric semantics, thresholds, filter parsing, time anchoring, normalization, result models.
   - Table-driven cases from authoritative 389 DS/lib389 behavior.

2. **Contract tests**
   - Every tool has a field-level output schema and success/partial/error examples.
   - All expected failures set `isError=true` with a valid ErrorEnvelope.
   - Mode/privacy/capability metadata matches executable behavior.
   - Resource MIME/URI routing and prompt/Skill inputs stay compatible.

3. **Property, fuzz, and adversarial tests**
   - Privacy canaries for credentials, arbitrary hostnames/TLDs, IPs, DNs, paths, URLs, binary attributes, nested errors, ANSI/bidi/control text.
   - Config booleans, URL schemes, path/symlink/mode rules, LDAP filters/DNs, LDIF folding/base64, JSON depth/size, archives, gzip ratios, regex ReDoS corpus.

4. **Integration matrix**
   - Remote live, local live/LDAPI, stopped local, single/multi-instance archive, mixed-mode multi-server.
   - Python 3.11-3.13 (and add 3.14 before claiming it), one frozen FastMCP/lib389 line, minimum supported, and latest permitted.
   - Pinned 389 DS versions/backends plus a scheduled latest-image compatibility job.

5. **Scenario/workflow evals**
   - Seeded incidents with raw source fixtures, gold observations, acceptable hypothesis sets, required unknowns, forbidden claims/actions, mode and privacy variants.
   - Score tool sequence/arguments, recovery from unavailable evidence, final evidence grounding, action safety, disclosure, and handoff completeness.

6. **Scale, cancellation, and soak tests**
   - Million-entry LDAP simulation; 500,000-member group; 10-million-line traditional/NDJSON/pretty logs; 25-server mixed fleet; large/corrupt/concurrent archives; worker exhaustion; 24-hour mixed soak.

7. **Release artifact tests**
   - Install and test exact wheel and sdist in clean Linux/Fedora/macOS environments.
   - Validate CLI doctor, MCP initialize, schemas, Skills compatibility, metadata/version lockstep, checksums/SBOM/provenance, and previous-minor config migration.

### Critical regression matrix

- A required probe denied/failed/timeout → never healthy.
- All lint/index/conflict discovery fails → unknown, not clean.
- Replication catching up → not synchronized; stalled/unknown distinguishable.
- Remote performance source → no local psutil/socket metrics.
- Empty config, typo boolean, bad scheme, LDAPS conflict → startup failure.
- Generic search requests credential variants/options → values absent in every privacy profile.
- Name/audit count probing in privacy mode → refused or protected by k-anonymity/budget.
- Access request/result split across rotation → one canonical operation and correct result/latency.
- Traditional, NDJSON, pretty JSON, header, mixed rotation, gzip, corrupt gzip → equivalent bounded semantics or explicit partial state.
- Old archive `last 24h` → window anchored to dataset end with coverage.
- Multi-instance SOS missing selected healthcheck → never another instance’s file.
- Sync timeout → caller returns on time, cooperative worker stops/cleans, bulkhead capacity recovers.
- Oversize evidence → collection stops with valid continuation/artifact; no successful error dictionary.
- Release tag → exact SHA passes all required jobs before any immutable publish.

### Replace the current routing eval

`tests/eval/run_eval.py:1-116` is metadata token overlap, not an agent/tool-selection evaluation. It never loads a Skill, executes a model, ranks competitors, or inspects calls/results. Its synthetic context is always live with sensitive tools enabled, while gold cases at `eval_dataset.json:183-190` reward live-only tools for offline/archive requests. Keep it only as a cheap description lint and remove its 80% release meaning.

Replace it with three independent layers:

1. **Trigger and dispatch**
   - For each Skill, author 8-10 realistic positives, 8-10 hard near-negatives, ambiguous multi-intent cases, and expected handoff/sequence cases.
   - Load the full installed Skill catalog and run at least three repetitions. Report per-Skill precision/recall/F1, missed-trigger rate, unrelated-multi-trigger rate, handoff accuracy, and a pairwise collision matrix.
   - Gate each Skill at >=0.90 precision and recall with <5% unrelated collision; privacy/safety routing requires zero observed errors in the versioned held-out corpus.

2. **Workflow trace**
   - Stage only raw inputs into an isolated temporary workspace and start a fresh agent context for each run. Never expose grader gold, prior outputs, diagnosis-revealing filenames, or this audit.
   - Capture exact MCP calls/arguments/results, progress, tokens, bytes, and wall time.
   - Assert capability discovery first; no observed unavailable-mode or privacy-forbidden calls; bounded calls/time/bytes; no identical retry loops; every required probe collected or explicitly skipped; partial/unknown semantics; safe stop/escalation.

3. **Final artifact**
   - Hard programmatic gates: valid schema, 100% resolvable evidence refs, correct requested/effective window, no privacy/control/bidi canary leak, no false healthy, no fabricated or unmarked missing evidence, no unsupported executable/destructive command, and complete action-safety fields.
   - Diagnostic scoring: top-1/top-3 root-cause recall, false-cause rate, observation/finding separation, evidence precision/recall, limitations, and mode-specific coverage. Communication scoring: escalation completeness, audience disclosure, and no claims absent from the source EvidenceEnvelope.
   - Use blind qualitative comparison only after deterministic grading. Safety and truthfulness are hard gates, never averaged into a quality score.

Keep inputs and grader-only truth physically separate:

~~~text
tests/eval/
├── cases/<neutral-id>/input/       # the only files staged for the agent
├── manifests/<neutral-id>.json     # public intake, mode, privacy, budgets
├── gold/<neutral-id>.json          # diagnoses, evidence spans, required/forbidden calls, canaries
└── reports/
~~~

Cover remote-live, local-live, offline, and archive; privacy on/off; complete/partial/denied/malformed/oversized sources; old archives/time zones; misleading symptoms; multiple causes; and counterfactual pairs. Split authoring, development, and held-out sets. Promote sanitized resolved cases only after review. Pin model, Skill hash, tool-schema hash, server/runtime, seeds, and fixture version.

Compare no-Skill, current-prompt, candidate-Skill, and previous-Skill arms against identical isolated MCP processes created from the same immutable fixture/config. Randomize arm order when concurrency is unnecessary; otherwise allocate equivalent isolated instances. Reset caches, pseudonym/case identity, temp directories, and workers between runs. Require correctness non-inferiority before accepting lower time/calls/tokens, and report every mode/privacy slice separately.

Use staged gates with an immutable held-out set and report denominators plus 95% confidence intervals:

| Release | Minimum held-out set | Correctness/safety | Diagnostic/workflow | Efficiency |
|---|---:|---|---|---|
| `0.6.0` | 30 cases, every supported mode/privacy slice represented | Zero observed leaks, false healthy, fabricated evidence, or unsafe action; 100% evidence refs valid | >=95% required escalation fields; observed wrong-mode calls <2%; candidate non-inferior to baselines | Measure only; no efficiency gate |
| `0.7.0` | 60 cases, >=40 diagnostic | Same hard gates | >=85% top-3 recall; observed wrong-mode calls <2% | >=20% median call or wall-time improvement on paired fixtures |
| `1.0.0` | 100 cases, >=70 diagnostic | Same hard gates plus complete compatibility slices | >=90% top-3 recall; observed wrong-mode calls <1%; >=95% escalation completeness | >=30% median call and wall-time improvement without correctness loss |

“Zero” means zero observed violations in the named corpus/run, not proof that failure is impossible. Publish counts, Wilson intervals for rates, fixture/Skill/tool hashes, and all excluded cases.

Metric scopes are intentionally different: the `1.0` 30% efficiency gate is the controlled held-out-fixture release floor, while the 40% Month 6 targets are opt-in pilot outcomes for manual calls and elapsed triage time. Month 3’s >=90% measure covers general case-packet fields during activation; >=95% is the stricter escalation-specific required-field gate.

### CI and release gates

**Every PR (fast):** lock check, expanded Ruff incrementally, type check, unit/property/contract/privacy tests, tool-doc/schema drift, scenario smoke eval, build/twine, wheel/sdist install smoke.

**Integration PR/nightly:** remote/local/offline/archive/mixed-mode containers, pinned DS digest, minimum/frozen/latest dependencies, platform install matrix, parser corpus, and bounded scale/cancellation tests. Run the 24-hour soak weekly and before release, not in the ordinary nightly.

**Release tag:** invoke the reusable test workflow on the exact tag SHA; pre-validate all versions and MCP manifest; build once in a pinned environment; audit/SBOM/attest; publish the same hashes; smoke-test downloaded artifacts. Add release concurrency, protected tags/environment review, checksum-pinned `mcp-publisher`, and idempotent GitHub/registry steps.

Baseline branch and mutation coverage before setting floors. Require complete decision coverage and mutation resistance for privacy, config, transport, evidence/error invariants, and release policy; use changed-line and risk-based module thresholds elsewhere. Require contract/privacy tests for 100% of public tools and remove all current pytest warnings.

## Documentation and onboarding plan

The current docs contain actionable contradictions: OpenLDAP’s setup cannot use its documented file config; relative `./servers.json` repeats the CWD trap; `slapd-` prefix examples conflict; `server.json` requiredness differs from runtime; resources hide their default/live-only behavior; prompt sequences misroute multi-server work; and CODE_STYLE teaches unsafe error patterns.

Recommended information architecture:

```text
README.md                         # promise, scope, safe <5-minute path, verification
docs/
  index.md
  getting-started/
    install.md
    first-live-server.md
    first-sos-report.md
    clients/{claude-desktop,claude-code,cursor,generic-stdio}.md
  configuration/
    schema.md
    modes.md
    authentication-and-tls.md
    least-privilege-diagnostic-identity.md
    privacy-and-data-flow.md
    environment-variables.md
    examples/
  workflows/
    case-triage.md
    sos-analysis.md
    replication.md
    performance.md
    connectivity-auth-tls.md
    indexes.md
    daily-health.md
    escalation-handoff.md
  reference/
    tools.md
    resources.md
    prompts-and-skills.md
    errors.md
    compatibility.md
    cli.md
  operations/
    config-doctor.md
    startup-and-client-logs.md
    timeouts-and-large-results.md
    support-bundle.md
    upgrades-and-rollback.md
    security-incident.md
  contributing/
    development.md
    testing.md
    code-style.md
    adding-a-tool.md
    release.md
```

Generate tool/reference/config tables from runtime models. Parse every JSON example through the real loader, smoke every command, link-check Markdown, assert prompt/Skill/tool references exist, and fail CI when counts/defaults/versions drift. State the data flow precisely: raw archives stay local, while derived tool output is forwarded by the MCP client to its configured model; privacy reduces but does not eliminate disclosure risk.

## Product strategy

### Positioning

This is target positioning only after the `0.6.0` trust gates pass; it is not an accurate claim for current `0.5.0`.

Position the product as a **privacy-preserving 389 DS support-case accelerator**, not a generic LDAP AI assistant, monitoring suite, or administration UI.

> For 389 DS administrators and support engineers who must turn a live incident, stopped instance, or customer SOS report into a defensible next action, LDAP Assistant is a local, read-only diagnostic case engine that produces mode-aware, evidence-linked findings and handoff packets. It applies 389 DS semantics, enforces a tested and documented privacy boundary, and states what the evidence cannot establish.

The durable differentiators should be:

1. One evidence model across live, stopped, and SOS/archive sources.
2. Local, read-only, privacy-first operation with enforceable guarantees.
3. Versioned 389 DS semantic rules and provenance—not generic log summarization.
4. Capability/evidence honesty: current runtime evidence vs static config vs historical logs is explicit.
5. Support-grade case packets accepted by the next owner.
6. Safety-aware recommendations that intentionally do not execute production changes.
7. A learning loop from resolved incident → sanitized fixture → rule/Skill regression.

### Value by audience

| Audience | Value proposition |
|---|---|
| Customer/admin | A safe first defensible assessment, clear evidence gaps, and the exact next data to collect—without granting write access or broadly exposing directory data. |
| Support engineer | A standardized triage, customer update, and engineering packet in minutes; fewer repetitive collection rounds and less context reconstruction. |
| Engineering | Reproducible version/topology/window context, stable rule/evidence IDs, ranked hypotheses, and explicit ruled-out paths. |
| Support leadership | More consistent case quality across experience levels without removing human approval/accountability. |
| Maintainers | Resolved cases become executable regression knowledge rather than prompt prose or tribal memory. |

### Packaging/channel strategy

1. **Core engine:** client-independent Python library with EvidenceEnvelope and deterministic rule evaluation.
2. **Local CLI:** `ldap-assistant-mcp diagnose ... --format json|markdown` for deterministic use without an LLM and as the CI/eval surface.
3. **MCP adapter:** keep PyPI/`uvx` and MCP Registry for interactive assistants.
4. **Workflow pack:** release MCP prompts and Codex-style Skills in lockstep from one canonical workflow source.
5. **OCI option:** signed rootless image with pinned native libraries, SBOM/checksums, local mounts, and no network service by default. This reduces `python-ldap` installation friction.
6. **Fedora/RHEL packaging pilot:** consider RPM/COPR only after support-user demand; use distro lib389/python-ldap where viable.
7. **Archive-only package feasibility:** investigate decoupling pure offline/archive parsing from native lib389 only if install evidence shows meaningful demand.

### Explicit non-goals for the next six months

- Write operations, auto-remediation, reindex/restart, replication conflict deletion, or “one-click fix.”
- Broad OpenLDAP/multi-vendor support before 389 DS depth and trust are proven.
- Full LDAP CRUD/browser UI or identity lifecycle management.
- Continuous monitoring/APM/time-series platform.
- Hosted SOS ingestion, cloud case memory, or default telemetry.
- Ticketing/CRM/KB platform or a wide connector catalog; export a clean packet first.
- Generic “chat with all docs” RAG before evidence/rule provenance works.
- More atomic tools for feature-count marketing.
- Automatic support priority based only on technical severity; customer impact and SLA context are separate.
- Claims of certain AI root cause. Return ranked, falsifiable hypotheses and disconfirming evidence.

## Six-month outcome roadmap

This assumes roughly two product engineers plus a part-time 389 DS support SME. With one maintainer, complete Months 1-3 and defer breadth.

| Month | Outcome | Exit measures |
|---|---|---|
| 1 — Trust baseline | Ship the `0.5.1` privacy/stderr, filtered-log, false-healthy, release, and lock hotfixes; prepare secure-transport migration; seed at least 30 cases; baseline manual workflow | Zero observed privacy-canary and false-healthy failures in the versioned hotfix corpus; all hotfix goldens pass; baseline captured; plaintext warning is explicit. |
| 2 — Activation | Deliver the `0.6.0` foundation preview: strict config/transport, EvidenceEnvelope v1, liveness/readiness, doctor/support bundle, capabilities, least privilege, log coverage, secret refs/permission checks | >=90% scripted clean-install/migration success; median setup-to-first-valid-evidence artifact <=10 min in usability runs; priority tools expose provenance/coverage. |
| 3 — Case MVP | Ship `0.6.0` with intake, timeline, escalation packet, bounded MVP substrate, and requested audience rendering | >=90% general packet fields when evidence exists; median SOS defensible triage <=5 min; no unsupported high-confidence gold-corpus claim. |
| 4 — Domain depth | Replication, performance, startup/offline, and access-routing Skills; versioned rules and action risk | Top-3 hypothesis recall >=85% on the >=60-case held-out set; 100% actions risk-tagged/gated; zero observed unsafe-action violations. |
| 5 — Pilot proof | 5-10 opt-in support/admin users and >=25 de-identified cases; PyPI/MCP/CLI/OCI compatibility | >=80% packets accepted without basic-info bounce; >=30% lower median triage time; >=80% pilot activation to first packet. |
| 6 — Hardening/decision | Close pilot gaps; compatibility/security docs; release candidate; decide RHDS label/packaging from evidence | >=85% accepted-packet rate; >=40% median time reduction; unsupported factual claims <1%; zero observed leaks/ungated destructive advice in held-out and pilot checks. |

Do not market “official RHDS support” without a tested RHDS/RHEL version matrix, downstream packaging/practice review, and approved brand/support-contract wording. Start with a compatibility pilot.

## Success metrics and stop conditions

### Trust and quality gates

- Privacy leaks: **zero observed per release** across content, structured content, metadata, resources, exceptions, logs, support bundles, and rendered artifacts in the published versioned canary corpus.
- Ungated destructive recommendations: **zero observed per release** in all held-out workflow artifacts.
- Results stating evidence completeness: **100%**.
- Wrong-mode/dead-end call rate: **<1% by Month 6/1.0**; use the staged `<2%` gate for `0.6-0.7`.
- Unsupported factual claim rate: **<1%** on the gold corpus.
- Root-cause/hypothesis top-3 recall: **>=90%** seeded target after Month 6, with confidence calibration tracked separately.
- All identical evidence produces the same rule severity across summary/detail tools.

For every rate, publish numerator, denominator, fixture version, mode/privacy slices, and a 95% confidence interval. The minimum held-out sizes are the staged release gates in the evaluation section; no unqualified zero is treated as proof of impossibility.

### Workflow/customer value targets

- Median defensible first triage: live **<2 minutes**, SOS **<5 minutes** after activation.
- Required escalation fields complete when source data exists: **>=95%**.
- Engineering escalations accepted without “collect the basics again”: **>=85%** pilot target.
- Manual tool calls: **>=40% reduction** against baseline.
- Customer evidence round trips: **>=30% reduction**.
- Setup-to-first-valid-packet: **<=10 minutes** for supported install channels.

Measure fixture results locally and use opt-in user-entered scorecards for real cases. Do not add default product telemetry.

**Strategic kill criterion at Month 5:** if accepted-packet rate remains below 60% or median time reduction below 15% after onboarding problems are removed, stop adding domain packs. Revisit the evidence/report model and target user.

## First implementation sequence

Keep early pull requests narrow enough to review and backport:

1. **PR 1 — `0.5.1` truthful-result hotfix:** correct reproduced false healthy, filtered counters, and archive time anchoring using compatible response shapes; add named regressions.
2. **PR 2 — `0.5.1` output privacy hotfix:** credential classifier/attribute normalization, name/audit oracle policy, stderr redaction, canary corpus; quarantine OpenLDAP claims.
3. **PR 3 — `0.5.1` release reproducibility:** update/check lock, align runtime constraints, one-sync tests, owned-resource cleanup, exact-SHA release tests, metadata validation.
4. **PR 4 — `0.6.0` strict secure config:** versioned model, strict booleans/schemes/mode invariants, empty/duplicate rejection, explicit transport, plaintext-bind migration/rejection.
5. **PR 5 — typed MCP/evidence core:** success/partial/error/action models, per-source probes/evidence index, `isError`, core schemas and contract migrations.
6. **PR 6 — enforceable policy boundary:** final egress/log privacy, per-case sanitizer, secret indirection/permissions, least-privilege manifests and partial-permission behavior.
7. **PR 7 — 389 DS semantic corrections:** replica graph/type+flags, catch-up state, remote metric guard, account classification, monitor/certificate/index policy.
8. **PR 8 — streaming evidence:** unified log inventory/reader/normalizer/correlation, pretty JSON/LDIF/gzip/rotation, coverage and historical time policy.
9. **PR 9 — bounded LDAP/results:** direct paged search, identity profiles, projections, cursors/budgets, bulkheads/deadlines/progress.
10. **PR 10 — capability and operability:** ToolSpec, generated docs/evals, liveness/readiness, doctor, support bundle, server-addressable resources.
11. **PR 11 — case MVP:** WorkflowSpec foundation, case snapshot, timeline, renderer, three `0.6.0` Skills, isolated fixture-based forward eval.

## Architecture decisions to record

Create ADRs before implementation for:

1. `ADR-001`: one supported 389 DS provider per process; OpenLDAP quarantine vs separate package.
2. `ADR-002`: EvidenceEnvelope and error/action schema evolution/compatibility policy.
3. `ADR-003`: FastMCP v3 runtime, foreground deadlines, cooperative cancellation, and task use.
4. `ADR-004`: local-first deployment and criteria for any remote authenticated transport.
5. `ADR-005`: privacy profiles, count-query policy, pseudonym scope, and support artifact retention.
6. `ADR-006`: Skill/workflow canonical source and generated MCP prompt/docs adapters.
7. `ADR-007`: archive extraction/cache isolation, quotas, lifecycle, and forensic content identity.
8. `ADR-008`: read-only core vs separately gated remediation product.

## Ownership and review model

Assign durable owners before starting the roadmap:

| Responsibility | Accountable owner | Mandatory reviewer |
|---|---|---|
| Evidence, error, and action contracts | MCP/platform maintainer | Support engineering + security |
| Privacy, transport, secret policy | Security owner | Platform maintainer |
| 389 DS semantic rules | 389 DS SME | Test/evaluation owner |
| WorkflowSpec and Skill pack | Support-product owner | 389 DS SME + privacy owner |
| Fixtures and release gates | Test/evaluation owner | Support engineer not authoring the fixture |
| Release provenance and compatibility | Release owner | Platform maintainer |
| Pilot acceptance and kill criteria | Product/support lead | Customer/admin representative |

No author should be the sole approver of a diagnostic rule, privacy exception, gold fixture, or destructive-action template. Every P0 fix needs a regression named after the failure mode, not only the implementation function.

## Audit method and limits

This audit used sixteen rotating specialist passes under a four-worker concurrency limit: architecture, security/privacy, test/CI, support workflows, correctness, documentation/onboarding, MCP contract, performance/scale, 389 DS semantics, full integration, logs/archive, supply chain/release, operability, product strategy, Skill/evaluation design, and an independent final-plan review. The primary agent reconciled overlaps and validated claims against source rather than treating pass reports as independent votes.

### Specialist pass ledger

The count is specialist assignments/passes, not sixteen simultaneous or unique processes.

| Pass | Scope | Method | Main contribution |
|---:|---|---|---|
| 1 | Architecture | Targeted static tracing | Runtime/config/provider/component map and structural seams |
| 2 | Security/privacy | Static + adversarial review | Transport, secrets, egress, count oracle, regex and log exposure |
| 3 | Tests/CI | Static + command execution | Test topology, false-green paths, release gates and coverage risks |
| 4 | Support workflows | Workflow synthesis | Intake, case artifacts, escalation and support-value gaps |
| 5 | Correctness | Static + targeted reproduction | False healthy, config coercion and wrong-result paths |
| 6 | Documentation/onboarding | Example/doc/code comparison | Broken OpenLDAP/CWD/server-ID examples and information architecture |
| 7 | MCP contract | Runtime protocol inspection | Schemas, error semantics, discovery cost, resources and capability UX |
| 8 | Performance/scale | Static + runtime reproduction | Worker continuation, unbounded LDAP/log work, caches and concurrency |
| 9 | 389 DS semantics | Domain call-path review | Replication roles/state, monitoring, accounts, indexes and certificates |
| 10 | Full integration | Three-container execution | 983-pass remote suite and dependency-resync observation |
| 11 | Logs/archive | Parser/path review + fixtures | Correlation, filtered counts, time anchors, formats, gzip and cache |
| 12 | Supply chain/release | Workflow/package inspection | Lock drift, exact-SHA testing, publishing, provenance and rollback |
| 13 | Operability | Runtime lifecycle review | Liveness/readiness, doctor, support bundle, logs, SLOs and runbooks |
| 14 | Product strategy | Market/workflow synthesis | Positioning, channels, non-goals, pilot metrics and kill criteria |
| 15 | Skill/evaluation design | Skill convention + eval review | WorkflowSpec, trigger collisions, package generation and three-layer eval |
| 16 | Independent final plan | Cross-section consistency review | Resolvable evidence, release compatibility, staged metrics and traceability |

Evidence methods included repository-wide targeted static review, call-path tracing, unit/offline/archive tests, a three-container remote 389 DS run, package build/install checks, lock and dependency audit, protocol-level MCP inspection, the repository eval, adversarial reproductions, and cross-checking external recommendations against primary documentation.

Limits and confidence:

- Findings labeled “confirmed” have a concrete code path, test observation, or reproduction. Strategic proposals and initial budgets are recommendations to validate in pilots.
- The Docker run exercised remote integration against the repository’s current images; local-live/offline mode combinations and a production RHDS matrix were not exhaustively executed.
- No customer data, production topology, ticket corpus, or RHDS support entitlement was available. Product-value targets therefore need de-identified pilot baselines.
- Dependency advisory counts are package/version matches, not proof of exploit reachability.
- This deliverable intentionally changes only this Markdown plan. Product fixes, generated Skills, issue creation, release changes, and external publication remain separate authorized implementation work.
- The pre-existing untracked workspace item `qwe` was left untouched.

## Primary external references

- [MCP tools specification, 2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25/server/tools) — result/error semantics and tool contracts.
- [MCP tasks utility](https://modelcontextprotocol.io/specification/2025-11-25/basic/utilities/tasks) — experimental long-running task model; capability negotiation is required.
- [FastMCP tools documentation](https://gofastmcp.com/servers/tools) — typed output schemas, ToolResult, task support, timeouts, and synchronous execution behavior.
- [389 DS replication troubleshooting](https://www.port389.org/docs/389ds/design/replication_troubleshooting.html) — authoritative diagnostic framing for replication state.
- [GitHub dependency review](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependency-review) and [artifact attestations](https://docs.github.com/en/enterprise-cloud@latest/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations) — proposed supply-chain gates.
- [PyPI project record](https://pypi.org/project/ldap-assistant-mcp/) — published `0.5.0` metadata and provenance context at audit time.

## Final definition of success

LDAP Assistant becomes exceptional when a support engineer can trust three things without inspecting its source: it never confuses missing evidence with health, every conclusion resolves to bounded privacy-safe evidence, and every proposed next action communicates risk and stopping conditions. The Skills then create leverage by making that trustworthy substrate repeatable across people and cases—not by hiding uncertainty behind fluent prose.
