# Optional local metrics implementation

## Authority and baseline

The user approved the metrics plan and explicitly authorized implementation
without the retired task-packet/validator/receipt protocol, retaining a recorded
baseline, tests, and independent read-only review. No retired audit task is used.

Starting HEAD: `70371374fde3ca4ad4d0ef132a527a50d5e5f8e7`, branch `main`, upstream
`origin/main`. Baseline manifest SHA-256:
`e53c4d37b0304dd70a54bdb70bee84f90feb793ac4388120e8cbc3c35096a2c8`.
The outer execution transcript records the baseline before product edits.

Pre-existing changes: modified `AGENTS.md`; untracked `IMPROVEMENT-PLAN.md`,
`docs/ROADMAP-1.0.md`, the three `docs/archive/` documents,
`scripts/ci-failures.sh`, and `scripts/ds-blog-demo.sh`. Only the roadmap is in
scope for an additive update. Other pre-existing changes are unrelated.

## Invariant and scope

Optional metrics describe observed tool activity and separately attributed
feedback without leaking diagnostic content, changing diagnostic behavior, or
claiming measured time savings. Disabled collection has no runtime resources.

Allowed changes: new metrics package and tests; settings/config loader, main
CLI, DS server lifecycle; README, tool/config documentation, registry environment
declarations, changelog, metrics methodology, this plan, and additive roadmap work.
No dependencies, LDAP operations, container resources, commits, or remote writes.

Pre-edit source trace: DS server constructs Logging/Timeout/ResponseSize middleware;
errors may be exceptions or error dictionaries; evidence status is present only
on some tools. `MCPSettings` and `_settings_from_dict` own settings; `main._run_cli`
owns local commands. Case tools already distinguish evidence completeness from
rendering success. None of these paths currently collects effectiveness metrics.

## Acceptance and proof

| Requirement | Planned proof | Status |
|---|---|---|
| Disabled default and configuration precedence | Settings and real-client tests; no files/workers/extra tools | Passed |
| All DS calls, truthful outcomes and repeat accounting | Real-client errors, timeout, cancellation, partial evidence, defaults, concurrency | Passed |
| Content-free events and feedback | Canary tests across privacy/debug combinations and malformed input | Passed |
| Bounded, exclusive, fail-open storage | Queue/file cap, permissions, competing writer, write-failure injection | Passed |
| Session-scoped optional feedback | Reference isolation, retries, conflicts, receipts and annotations | Passed |
| Offline truthful reporting | Overlapping imports, interrupted runs/calls, gaps, invalid schemas, runtime distributions | Passed |
| Compatibility and unchanged diagnostics | Existing relevant suites, non-live suite, FastMCP 2/3 and stdio checks | Passed |
| Documentation and independent review | Methodology, frozen bundle identity, externally read-only reviewer | Approved |

## Verification record

Before edits: `env -u LDAP_SERVERS_CONFIG .venv/bin/pytest
tests/dirsrv_mcp/test_middleware_runtime.py
tests/dirsrv_mcp/test_phase0_config_loader.py
tests/dirsrv_mcp/test_operability_surface.py -q`: exit 0, 48 passed.
Environment: macOS, Python 3.12.10, FastMCP 3.4.2, MCP 1.28.1, Pydantic 2.11.7.

After the final product/test change, all commands ran from the repository root:

- `.venv/bin/pytest -m "not live" -q --tb=short`, with `LDAP_*` variables removed
  from the child environment: exit 0, **1435 passed, 24 skipped, 114 deselected**,
  11 existing warnings. All 33 metrics tests ran, including the stdio subprocess.
  Existing integration-dependent skips/live deselections do not establish live
  LDAP or container integration coverage; neither is required for this collector.
- `env -u LDAP_SERVERS_CONFIG PYTHONPATH=/private/tmp/ldap-metrics-fastmcp2:src
  .venv/bin/python -m pytest tests/metrics
  tests/dirsrv_mcp/test_middleware_runtime.py -q --tb=short --show-capture=no`:
  exit 0, **40 passed**, 2 upstream deprecation warnings. FastMCP 2.13.0 and its
  dependencies were installed in a task-owned temporary directory; project
  dependencies and the existing environment were not resynchronized.
- `.venv/bin/ruff check src tests`: exit 0.
- `git diff --check`: exit 0.
- `uv lock --check --offline --cache-dir /private/tmp/ldap-metrics-uv-cache`: exit 0.

Initial archive failures were caused by free space below the existing 1 GiB
extraction guard. After the user freed space, the complete suite passed without
changing that guard. FastMCP 2 exposed cancellation of lifespan cleanup; bounded
writer flushing now uses a shielded AnyIO scope on both supported versions.

## Independent review and local completion

The first read-only review found a P2: evidence gap flags could upgrade explicit
`unavailable` to `partial`. Both override paths now preserve `unavailable`, with
a healthcheck discovery-failure regression. A fresh reviewer approved the complete
corrected candidate, independently reran six adapter cases, and verified all 23
candidate hashes before and after review.

Final reviewer task: `01a1b2fb-2628-73b3-a48c-8094ae158b66`. The separate process
ran with `--sandbox read-only --ignore-user-config --ephemeral`; the execution
witness includes denied temporary writes. Read-only enforcement is not inferred
from a JSON field. Reviewed candidate SHA-256:
`d97264830c26b7a90d5cfeab0c7fc9dc825fdaffc3594526897673cbcafeb5f0`.

See [independent review](reviews/metrics-review.md),
[structured verification](evidence/metrics-verification.json), and
[completion bundle](evidence/metrics-completion-bundle.json). The recorded hashes
identify the original review artifacts. The metrics guide and verification notes
use generic client names in this history.

Local implementation is complete and uncommitted. Next planning candidate:
pilot calibration with a managed MCP client and operational collection setup, after
separately authorized integration from a clean checkout. No rollout, publication,
LDAP integration, or calibration run was performed by this task.

## Stop conditions and rollback

Stop for leaked canaries, changed diagnostic behavior, unresolved material review
findings, or missing required verification. Disable metrics for operational
rollback; retain the operator's existing files. Reverse only this task's diff
against the recorded baseline, preserving pre-existing work. Protected/ignored
configurations and customer archives are not inspected. Completion remains local;
no staging, integration, publication, or release is authorized.
