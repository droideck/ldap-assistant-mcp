# Roadmap to 1.0

**Status:** living document — the single source of truth for release planning. Supersedes
`IMPROVEMENT-PLAN.md` (archived at [docs/archive/IMPROVEMENT-PLAN-0.5.md](archive/IMPROVEMENT-PLAN-0.5.md)),
the July 2026 global audit (archived at [docs/archive/GLOBAL_AUDIT_2026-07.md](archive/GLOBAL_AUDIT_2026-07.md)),
and the retired task control plane (archived at [docs/archive/ROADMAP-audit-2026-07.json.md](archive/ROADMAP-audit-2026-07.json.md)).
Update the status boxes in the same PR as the work; append to the revision log at the bottom.

---

## 1. Purpose and product identity

**ldap-assistant-mcp 1.0** is *the LDAP assistant for 389 Directory Server*: read-only,
support-grade diagnostics for live servers, stopped instances, and SOS reports — with a
growing, deliberately small read-only OpenLDAP provider.

What 1.0 **is**:

- Read-only by construction, with a frozen, tested compatibility contract (§3).
- Truthful: no result may claim health it did not observe (`evidence_status` everywhere).
- Private by default: zero canary leaks across every output channel is a hard release gate.
- Deployable locally over stdio (supported) and remotely over single-tenant streamable-HTTP
  (opt-in, one deployment = one trust domain).
- Verified by container-based integration testing across live, replicated, TLS, local/LDAPI,
  offline, and archive topologies, end-to-end against the packaged artifact.

What 1.0 **is not** (tracked in §8, not abandoned):

- Not a write/remediation tool — write mode is investigated (§7); a later ADR decides
  whether and how it ever ships, and "stay read-only" is a first-class outcome.
- Not multi-tenant — the HTTP transport serves one trust domain per deployment.
- Not an OpenLDAP diagnostics peer — the OpenLDAP provider ships a basic, correct,
  clearly-scoped read-only subset; OpenLDAP→389 DS migration assessment is a post-1.0 track.

The package name stays `ldap-assistant-mcp` and the registry identity stays
`io.github.droideck/ldap-assistant-mcp` — registry versions are immutable and renames burn
the identity ([MCP registry versioning](https://modelcontextprotocol.io/registry/versioning)).
With a real (if small) OpenLDAP provider, the generic name is honest.

## 2. Current state (verified 2026-08-24)

- `v0.5.0` tagged 2026-07-01. `main` carries nine unreleased commits — six substantive
  (`7a4d668`, `c36eb13`, `9aba74c`, `73a569a`, `5017fd9`, `7037137`, oldest first; ~17.5k
  lines) plus three CI/dependabot — that implement all fifteen audit-remediation tasks (T001–T015; state record in the archived
  ROADMAP JSON): truthful diagnostics, strict config, transport safety, secret indirection,
  streaming log readers, pagination, the `LAMCP-*` typed error envelope, capability/liveness/
  readiness tools, the case-workflow MVP, and the `doctor`/`support-bundle` CLI.
- CHANGELOG `[Unreleased]` names **three breaking changes targeted at 0.6.0** (strict config
  failures; remote plaintext SIMPLE-bind refusal; world-readable-config-with-inline-password
  refusal) with migration notes already written. **0.6.0 is code-complete and unreviewed.**
- Surface: 49 read-only tools, 9 prompts, 3 resources; stdio only; no auth. README and both
  TOOLS.md files are stale (README still says 42 tools); `server.json` declares 1 of ~23 env vars.
- Testing: 1320 tests; CI runs four container jobs per PR (3-node remote, LDAPI-local,
  multi-local, offline) plus a py3.11–3.13 matrix; releases re-run everything at the tag SHA.
  Known holes: replication integration coverage is zero (the mesh code exists only in
  `scripts/ds-dev.sh`), no real LDAPS connection test, no on-disk fixtures, no coverage
  tooling, eval is 39-case lexical routing only, no packaged-artifact e2e.
- OpenLDAP: a 2-tool experimental stub that bypasses the sanitizer/middleware, behind
  `LDAP_MCP_EXPERIMENTAL_OPENLDAP`; `provider_type` is decorative in the connection layer.
- Valuable unmerged branch: `origin/docker-podman-fix` (podman support, container-script
  hardening, script regression tests).

## 3. The 1.0 contract (frozen surfaces)

Published as `docs/COMPATIBILITY.md` in 0.9.0; frozen at 1.0.0. A surface is either in this
list or explicitly labeled experimental.

| # | Surface | Freeze rule after 1.0 |
|---|---|---|
| 1 | Tool names + input schemas — all non-experimental tools, enumerated by the contract snapshot (49 DS tools today; the graduated OpenLDAP subset joins in 0.8) | Removal/rename/type change = major; additions = minor |
| 2 | Output envelope + per-tool output schemas (envelope-adopting tools) | Additive fields = minor; removals/renames/type changes = major |
| 3 | `LAMCP-*` error registry, `error_code`/`category`/`retryable`, `try_instead` | Codes never reused or renumbered |
| 4 | Evidence vocabulary: `evidence_status` values, evidence-ID format, finding severities | Value-set changes = major |
| 5 | Config: `servers.json` fields + strictness semantics, all env vars **except the experimental `LDAP_MCP_TRANSPORT`/`LDAP_MCP_HTTP_*` set**, secret indirection, precedence | Tightening that rejects previously-valid config = major |
| 6 | CLI: `ldap-assistant-mcp`, `doctor`, `support-bundle`, flags, documented exit codes | Exit-code semantics frozen |
| 7 | Privacy behavioral guarantees per mode (canary-tested; see §6.2) | Weakening = never; strengthening = minor |
| 8 | Prompt and resource names + argument lists | Content may evolve; names/args frozen |

**Experimental at 1.0** (labeled in tool descriptions and docs, exempt from freeze):
remote-HTTP transport details, OpenLDAP tools beyond the declared basic subset, internal
Python APIs, log-message text, playbook content.

**Deprecation policy (from 0.9.0):** pre-1.0, breaking changes are allowed at minor releases
with CHANGELOG migration notes written at commit time (the 0.6.0 pattern). Post-1.0,
deprecations warn for at least one minor release before removal; removals only at 2.0.

## 4. Version ladder

| Version | Theme | Status |
|---|---|---|
| 0.6.0 | Truthful hardening (ship what's on `main`) | code-complete, pre-tag work below |
| 0.6.x | Integration-coverage hardening series | not started |
| 0.7.0 | Structured contract + integration bed (last broadly-breaking release) | not started |
| 0.8.0 | Coverage & comparison | not started |
| 0.9.0 | Release candidate: contract freeze + remote opt-in | not started |
| 1.0.0 | Support-grade GA | gates in §5 |

### 4.1 — 0.6.0 "Truthful hardening" (~1–2 focused weeks)

The December review covered all 17 commits from `v0.5.0` through `42d9d71`
and the pending transport and replication changes. Regression checks cover
explicit URLs missing a host, absent TLS settings in case evidence,
supplier-reported update errors, and missing live CI inventories.

- [ ] **Structured review pass** over the six substantive unreleased commits (`7a4d668`,
      `c36eb13`, `9aba74c`, `73a569a`, `5017fd9`, `7037137`, oldest first), focused on the three breaking behaviors, all
      privacy-relevant diffs, and the error-contract surface; manually verify the three
      migration scenarios against a real config. Findings recorded here. (Right-sized
      replacement for the retired per-task re-review protocol.)
- [ ] **Planning-doc reconciliation**: this document + `docs/archive/*` committed; `AGENTS.md`
      durable-sources references fixed; decide the `execute-ldap-assistant-plan` skill's fate
      (parked pending regeneration against this roadmap — retire or regenerate; its
      `SKILL.md`, `references/task-contract.md`, and `scripts/validate_execution_state.py`
      still reference the retired audit paths, and `validate_execution_state.py:1400`
      hard-fails unless `roadmap.audit_path` names the deleted audit file, so the skill is
      non-runnable as-is).
- [ ] **Doc truth pass**: README (49 tools / 9 prompts / 3 resources, operability + case
      surface, doctor/support-bundle, breaking-changes callout), `dirsrv_mcp/TOOLS.md`
      (add the operability + case tools, 3 new prompts, `ldap://{server}/config` resource),
      `openldap_mcp/TOOLS.md` (remove the `servers.json` instructions the provider ignores;
      document the experimental gate), `docs/DEVELOPMENT.md` architecture tree,
      `docs/TESTING.md` counts/jobs, `docs/RELEASE.md` stale `server.json` wording.
- [x] **Registry manifest** declares all 26 runtime environment variables, marks bind credentials as secret, and validates against the registry schema.
- [ ] **Release-engineering**: extend `scripts/check-version-consistency.py` to the README
      badge; resolve or re-affirm the fastmcp constraint drift warning (`fastmcp.json` `<3`
      vs pyproject `<4`) — decision belongs to the 0.7 fastmcp strategy item, so at minimum
      align the two files.
- [ ] **Merge `origin/docker-podman-fix`** (podman support + script hardening + script
      regression tests) — the release gate runs these scripts.
- [x] **Marker hygiene**: register `replication`, `tls`, `e2e`, `eval_llm`, `openldap` markers
      + `--strict-markers`; add `live` (+`replication`) to `test_replication.py`; add
      `LDAP_MCP_REQUIRE_LIVE=1` fail-loud behavior to CI live jobs so missing
      `LDAP_SERVERS_CONFIG` fails instead of silently skipping; meta-test asserting every
      live-fixture consumer carries `live`.
- [ ] **SECURITY.md**: add the 0.6.x row; state the 0.5.x end-of-support.
- [ ] **Housekeeping**: remove stale pre-restructure `__pycache__` shadow dirs under `src/`;
      triage the 24 local branches; delete root `IMPROVEMENT-PLAN.md` (content archived at
      `docs/archive/IMPROVEMENT-PLAN-0.5.md`); commit or delete the untracked
      `scripts/ds-blog-demo.sh` and `scripts/ci-failures.sh` (the 0.7 fixture factory builds
      on the former) and the remaining untracked root notes.
- [ ] Version lockstep bump (pyproject, uv.lock, `server.json` (both version fields), CHANGELOG heading, README
      badge) → pre-tag gates per `docs/RELEASE.md` → tag `v0.6.0` → post-publish verification.

### 4.2 — 0.6.x hardening series

Small releases; each item independently shippable.

- [ ] **Replication integration tier** (the flagship gap): new `scripts/ds-repl-test.sh`
      extracting the working mesh code from `ds-dev.sh` into the shared lib; containers
      `ds-repl-1`/`ds-repl-2` (ports 34893/34894), subcommands `create` / `lag` / `conflict` /
      `orphan` / `spof` / `status` / `remove`. New `tests/dirsrv_mcp/test_replication_live.py`
      (`live` + `replication`) asserting **content, not shape**: healthy-mesh symmetry; lag
      named in findings; seeded `nsds5ReplConflict` entries found (and count-only in privacy
      mode); unreachable agreement flagged, not omitted; 3-node chain SPOF asymmetry exposed;
      cross-supplier convergence sanity check so the harness itself can't go vacuous.
      New per-PR CI job `test-replication`.
- [ ] **TLS tier**: export container CA certs in `ds-test.sh`; `test_tls_live.py` (`live`+`tls`):
      LDAPS with `tls_verify=true` + correct CA works end-to-end through a real tool;
      wrong/absent CA → typed connection error with no plaintext fallback;
      `tls_verify=false` connects with the documented warning. Rides the existing `test` job.
- [ ] **Coverage + lint step 1**: `pytest-cov` advisory reporting in CI; ruff `select` widened
      to `F,E9,E,W,I` (own PR).
- [ ] **Timeout polish** (from the archived Phase 5): upper bounds; clamp
      `_coerce_float_setting` in the JSON loader to match the env path; reject unknown
      `settings{}` keys the way server entries already do.

### 4.3 — 0.7.0 "Structured contract + integration bed" (last broadly-breaking release)

- [ ] **Common result envelope + output schemas**: `type` / `server` / `mode` /
      `privacy_mode` / `evidence_status` / `summary` / `findings[]` / `limitations` /
      `next_steps` defined once; FastMCP output schemas declared on the ~12 major diagnostic
      tools (`first_look`, `run_healthcheck`, replication trio, `get_performance_summary`,
      `analyze_*_log`, archive trio, `list_servers`). Everything downstream (evals, comparison,
      the freeze) depends on this — it moves ahead of the old plan's "0.8.x" placement.
- [ ] **Contract-snapshot test**: tool list + input/output schemas + `LAMCP-*` registry
      serialized to a checked-in snapshot; advisory failure until 0.9, blocking after.
- [ ] **Fixture factory**: `scripts/make-fixtures.sh` grown from `ds-blog-demo.sh` + the
      `ds-dev.sh` activity generator — spin the drift topology, generate real log traffic
      (unindexed searches, errors, replication), capture an SOS tree / multi-thousand-line
      `dse.ldif` / rotated+gz log family, sanitize deterministically (TEST-NET IPs,
      `ds-fixture-N.example.com`), write `tests/fixtures/MANIFEST.json` (DS version, image
      digest, generator SHA). Checked-in budget ≤5 MB compressed; SOS as tarball. Retarget
      the synthetic-only archive/offline suites with golden-fixture variants.
- [ ] **Privacy-canary corpus + zero-leak gate** (1.0 gate, §5): canaries seeded by the
      generator (`uid=CANARY-SENSITIVE-NNN`, `canary+NNN@leak.example`, planted log lines,
      `userPassword` values) listed in `tests/fixtures/canaries.json`; a test walks the FULL
      JSON output of every tool in privacy mode (archive/offline half non-live; live half
      seeded via `ds-test.sh`) asserting no canary appears — plus the inverse test proving
      canaries are reachable with `expose_sensitive_data=true`, so the gate can't pass vacuously.
- [ ] **E2E stdio**: build the wheel, install into a scratch venv, drive the
      `ldap-assistant-mcp` subprocess with a real MCP client against the ds-test containers
      (handshake, tool list + schemas, `first_look` real findings, privacy default, malformed
      call → proper MCP error). Runs at the end of the existing `test` job.
- [ ] **Remote enablers** (worth doing regardless of transport): sanitizer-scope seam
      (`self.sanitizer` accessor so per-session resolution is possible later); move the
      process-global `ldap.set_option` timeout calls to set-once-at-startup;
      `--transport`/`LDAP_MCP_TRANSPORT` parsing accepting only `stdio` for now; document
      `bind_password_file` as the recommended mode for long-running deployments.
- [ ] **OpenLDAP provider foundation** (decision #2, §9): wire the privacy sanitizer and the
      Logging/Timeout/ResponseSize middleware into `OpenLDAPMCP`; `supports_config_path=True`
      so `servers.json` works; make `provider_type` real (validated, dispatched on) instead of
      decorative; first basic tools — server/connection info, root DSE capabilities read,
      `whoami` — still behind `LDAP_MCP_EXPERIMENTAL_OPENLDAP`. Own test image
      (`containers/openldap/Containerfile` built from Debian/Fedora `slapd` — Bitnami moved to
      its legacy program, osixia is stale) + `scripts/openldap-test.sh` (same ownership-label
      conventions, port 35891) + `test_openldap_live.py` (`live`+`openldap`) CI lane.
      Principle: **basic and correct first, mirroring 389 DS tools only where the OpenLDAP
      semantics are genuinely equivalent** — every tool needs a verified-against-real-slapd test
      before it registers.
- [ ] **Write-mode investigation** (decision #3, §7): survey → short findings doc → feeds the
      later ADR. No write code in 1.0.
- [ ] **fastmcp 2/3 strategy**: add a fastmcp-3.x CI leg or narrow the constraint; document.
- [ ] **LDAPI path discovery**: replace the hardcoded socket path with lib389
      `Paths(serverid)` discovery + legacy fallback + tests.
- [ ] **Sanitizer round 2**: fix the residual fail-open spots (`case.py` nested evidence data
      → deny-by-default like the rest of the module; `config.py` plugins branch; consistent
      count bucketing) + the archived-Phase-5 items (generalize the free-text FQDN heuristic,
      cap scanned bytes per `sanitize_text` call, wall-clock guard for user regexes); add an
      enforcement test that `_PRIVACY_DISABLED_TOOLS` matches the `create_privacy_error` call
      sites; fix the `inspect_log_coverage` missing-`logs`-tag capability misclassification.

### 4.4 — 0.8.0 "Coverage & comparison"

- [ ] **OpenLDAP basic tools, batch 2**: `cn=monitor` statistics, basic `cn=config` (`olc*`)
      read, health basics, privacy-wired search/browse — the same correctness bar; then
      **graduate the declared basic subset from experimental** (flag no longer required for
      those tools; the rest of the provider stays gated).
- [ ] **Baseline/snapshot comparison**: generalize `compare_dse_configs` into
      compare-against-known-good using the golden fixtures; timeline reconstruction, change
      correlation, and `build_archive_case_summary` from the archived Phase 5.
- [ ] **Resource model beyond live cn=config**: archive/log/playbook resources that work
      offline and honor privacy mode.
- [ ] **`389ds-test-env` repo skill** (`.agents/skills/389ds-test-env`, symlinked from
      `.claude/skills/` like the existing skill): topology catalog (which script for
      which intent, port map), safety contract (AGENTS.md container rules, ownership label
      `ldap-assistant-mcp.owner=ds-scripts`, fixed names), tier runbook (exact pytest/marker
      commands per tier), failure interpretation (job↔script map, container-log commands,
      classic failure smells), teardown rules. Explicitly distinct from the machine-global
      `389ds-container` skill (which targets the 389-ds-base repo) — both descriptions say so.
- [ ] **Nightly workflow** (`.github/workflows/nightly.yml`): DS-version matrix
      (`dirsrv:latest` + pinned stable) × {live, replication, TLS, e2e} plus one OpenLDAP
      image lane; fixture-drift job
      (regenerate fixtures fresh, run archive/offline suites against the fresh capture);
      advisory LLM scenario evals (`continue-on-error`); failures update a pinned issue.
- [ ] **Eval evolution**: dataset → all 49+ tools (lexical PR gate stays at ≥80%);
      `tests/eval/run_llm_eval.py` scenario evals (`eval_llm`, skipped without API key) judged
      against generator ground truth — the blog-demo drift table (DSCLE0002/SSHA, audit off,
      `notes=A`) and the replication fault scenarios are the first two calibration sets.
      Nightly advisory, never a PR gate. This item also defines the two calibration metrics —
      top-3 hypothesis recall and wrong-mode call rate, computed against scenario ground
      truth — and records the judged baseline at the 0.8 release in a checked-in
      `tests/eval/baselines/<version>.json`.
- [ ] **MCP-in-container e2e topology**: `containers/mcp/Containerfile` (slim Python + built
      wheel); CI job runs DS containers on a named network and drives
      `docker run -i --network …` as the client's stdio subprocess — operator-local client,
      containerized MCP, remote DS. Validates remote-live mode + the deployment story.
- [ ] **Quality gates armed**: coverage threshold (`--cov-fail-under`, target ≈85% on
      `src/ldap_assistant_mcp`), ruff final scope (`+B,UP,SIM`).
- [ ] **3–4 deep-incident skills/prompts** (right-sized from the audit's eight).
- [ ] **Go/no-go honesty checkpoint** at exit: is the case workflow being used on real cases?
      (Replaces the audit's kill criterion with a scheduled review.)

### 4.5 — 0.9.0 "Release candidate"

- [ ] **Contract freeze**: `docs/COMPATIBILITY.md` (the §3 table + deprecation policy);
      contract-snapshot test becomes release-blocking. 0.9.x allows patches only — a contract
      change resets to another 0.9.x, never a feature milestone.
- [ ] **Remote single-tenant HTTP ships opt-in** (decision #4, §9): `LDAP_MCP_TRANSPORT=http`,
      `LDAP_MCP_HTTP_HOST` (default `127.0.0.1`) / `LDAP_MCP_HTTP_PORT`; **non-loopback bind
      refuses to start without token auth** (FastMCP JWT/static-bearer verifier — the server
      is a pure resource server, no in-process token issuance); TLS terminated by reverse
      proxy with shipped nginx/caddy guidance and "never plain HTTP off-host";
      `doctor`/`support-bundle` report MCP transport + auth posture (distinct from the
      per-server LDAP transport `doctor` already shows); HTTP security test lane
      (`test_http_transport_security.py`) including no-token/wrong-audience/expired refusal
      and non-loopback-without-auth startup-refusal tests. Documented plainly: **one deployment =
      one trust domain** (all callers share one pseudonym scope, one config, one filesystem).
      Threat-model checklist in Appendix A must be fully checked.
- [ ] **Privacy-canary corpus complete** across all output channels (tool results, error
      dicts, stderr, case packets, support bundle — HTTP path included).
- [ ] **SECURITY.md**: 1.x support-matrix statement (latest 1.x minor supported; 0.x
      end-of-support 3 months after 1.0).
- [ ] **Registry/marketplace completeness**: `glama.json`; GitHub Release body sourced from
      the CHANGELOG section; mcp.so/PulseMCP manual submissions; revisit Smithery now that a
      remote mode exists; consider artifact attestations.

### 4.6 — 1.0.0 "GA"

Tag when every §5 gate is green at the tag SHA. Announce with the identity statement from §1.

## 5. 1.0 release gates

Every gate names its verification; a gate without a green verification is not passed.

| Gate | Bar | Verified by |
|---|---|---|
| Compatibility contract | `docs/COMPATIBILITY.md` published; snapshot test blocking | CI job at tag SHA |
| Privacy | **Zero canary leaks** — hard, not right-sized — across tool results, errors, stderr, case packets, support bundle, and `docs/case-studies/` content, in privacy mode, live + offline + archive halves; inverse test proves reachability | `test_privacy_canary.py` suite (incl. a case-studies scan), release-blocking |
| Diagnostic truth | Zero false-healthy and zero fabricated-evidence results on the scenario corpus; 100% evidence-ref validity in case packets | Deterministic scenario assertions against fixture/fault-generator ground truth, in container CI, release-blocking (LLM-judged quality stays advisory in T6) |
| Calibration | Top-3 hypothesis recall and wrong-mode call rate reported per release; no >5-point regression vs the previous release | `run_llm_eval.py --compare-baseline` vs the checked-in 0.8 baseline (`tests/eval/baselines/`), run at tag SHA |
| Remote transport | Appendix A fully checked; non-loopback-without-auth startup refusal and no-token/wrong-audience/expired refusals green | `test_http_transport_security.py` at tag SHA + Appendix A sign-off in the release PR |
| Reproducible release | Full suite at the exact tag SHA; version lockstep incl. README badge; clean-host `uvx ldap-assistant-mcp==1.0.0` verification | release.yml + RELEASE.md checklist |
| Real-world validation | 3–5 sanitized written case studies (real SOS/live incidents diagnosed end-to-end) | `docs/case-studies/` checked in and covered by the Privacy gate's scan |
| Integration matrix | Container suite green on ≥2 389 DS streams and ≥1 OpenLDAP version | Nightly matrix (incl. the OpenLDAP lane) + `test-openldap` job at tag SHA |
| Test tiers | T0–T5 and T7 green (§6.1; T6 advisory with baseline recorded) incl. `LDAP_MCP_REQUIRE_LIVE=1` zero-silent-skips, replication scenarios, TLS trio, e2e on the uvx-installed wheel + containerized-MCP topology | pytest.yml + nightly at tag SHA |
| Docs truth | README/TOOLS/TESTING/DEVELOPMENT match reality; `389ds-test-env` skill current | Automated count check (extend `scripts/check-version-consistency.py` to assert README/TOOLS.md tool counts equal the live registry) + RELEASE.md checklist for prose |

## 6. Testing strategy (cross-cutting)

### 6.1 Test-tier model

| Tier | What | Markers | Runs on |
|---|---|---|---|
| T0 | Unit/non-live (in-memory FastMCP client + golden fixtures) | — | PR (3.11–3.13), nightly, release |
| T1 | Container-live (existing 4 jobs) | `live` | PR, nightly, release |
| T2 | Replication scenarios (healthy/lag/conflict/orphan/SPOF) | `live,replication` | PR, nightly, release |
| T3 | TLS/LDAPS trio | `live,tls` | PR (rides T1 containers), nightly, release |
| T4 | E2E: packaged wheel over stdio; MCP-in-container topology; HTTP lane once shipped | `e2e` | PR, nightly, release (uvx wheel) |
| T5 | Eval — lexical routing (≥80%, all tools) | — | PR, nightly, release |
| T6 | Eval — LLM-judged scenarios vs fixture ground truth | `eval_llm` | nightly advisory only |
| T7 | DS-version matrix + fixture-drift regeneration | — | nightly |

### 6.2 Fixture + canary principles

Fixtures are **generated, sanitized, and checked in** (`scripts/make-fixtures.sh`,
`tests/fixtures/`, `MANIFEST.json` records DS version/image digest/generator SHA) so they are
regenerable per DS version and drift is detected nightly rather than by users. The canary
corpus (`tests/fixtures/canaries.json`) is seeded *into* the fixtures and the live test
environment; the zero-leak gate walks complete serialized outputs, and the inverse test keeps
it honest. Synthetic inline fixtures remain for fast unit paths — golden variants are added,
not substituted.

### 6.3 Container safety

All topologies are created and destroyed only through the `scripts/ds-*.sh` and
`scripts/openldap-test.sh` family, which label resources `ldap-assistant-mcp.owner=ds-scripts` and
refuse to remove unlabeled resources. CI's hand-rolled `docker run` jobs get the same labels
(or move into the scripts) as part of the `docker-podman-fix` merge. Fixed names + disjoint
port ranges per topology: test 33891-3/36361-3, local 34891-2, repl 34893-4, dev 3389-91,
blog 4389-90, openldap 35891.

## 7. Write-mode investigation (0.7 task; a post-1.0 ADR decides)

1.0 stays read-only by construction. Before any write design, survey how comparable DB/server
MCP servers handle write access, and produce a short findings doc + ADR draft. Starting points
from an initial scan (2026-08-24):

- **Postgres MCP Pro** (`crystaldba/postgres-mcp`): `--access-mode=restricted|unrestricted`;
  restricted wraps SQL in read-only transactions **and** parses every statement to reject
  escape attempts — and a read-only bypass has still been claimed publicly, the cautionary
  tale that a server-side flag alone is not a boundary
  ([repo](https://github.com/crystaldba/postgres-mcp); bypass claim via an unverified
  secondary source — confirm against a primary CVE/GHSA/upstream issue during the survey).
- **AWS Labs postgres-mcp-server**: `--readonly` flag [not honored issue](https://github.com/awslabs/mcp/issues/911) —
  flags rot without tests pinning them.
- **MongoDB MCP** (`mongodb-js/mongodb-mcp-server`): `--readOnly` / `MDB_MCP_READ_ONLY`
  restricts to read/connect/metadata tool classes; separate `disabledTools` list; official
  best practice pairs the flag with a **dedicated read-only DB user** so the database enforces
  what the server promises ([docs](https://www.mongodb.com/docs/mcp-server/configuration/enable-or-disable-features/),
  [security best practices](https://www.mongodb.com/docs/mcp-server/security-best-practices/)).

Lessons to test against our design: (a) defense in depth — the LDAP analogue of the read-only
DB user is a least-privilege bind DN, which we should document today; (b) capability classes
(read/metadata/write) beat per-tool blacklists; (c) the read-only promise needs a pinning
test (we already have one). Working hypotheses for the ADR to evaluate — not commitments, and
"never ship writes" remains a first-class option: separate write tools (never mutated read
tools), unregistered when disabled, triple-gated (env + per-server config + per-call confirm
token), `dry_run=True` default, mandatory 0600 JSONL audit log; task-class operations (e.g.
backup) considered before anything riskier; config remediation treated as the highest-risk
class.

## 8. Post-1.0 parking lot

- **OpenLDAP→389 DS migration assessment** (deferred by decision #2): tier 1 — offline
  `assess_openldap_config` / `assess_openldap_schema` / `assess_openldap_export` tools parsing
  user-supplied `slapd.d` + `slapcat` LDIF exports via `lib389.migrate` (already a dependency;
  it backs the official [`openldap_to_ds`](https://www.port389.org/docs/389ds/howto/howto-openldap-migration.html)
  tool). Sources declared in a config section, never tool-argument paths; outputs are counts
  and classifications, never entry content; framed "advisory only — run `openldap_to_ds` to
  apply"; `execute_plan()` is never called. Tier 2 — `preview_migration_plan` against a
  configured 389 DS target (read-only against the target). Offline fixtures
  (`tests/fixtures/openldap/`) can be generated by the 0.7 OpenLDAP container.
- **Write mode**: whatever the §7 ADR recommends — if it proceeds, the candidate first scope
  is a backup task with the full gating shape, then reindex/compaction; "stay read-only" is a
  valid outcome.
- **Multi-tenant remote**: OAuth 2.1 resource server per the
  [2026-07-28 MCP spec](https://blog.modelcontextprotocol.io/posts/2026-07-28-release-candidate/)
  (PKCE, resource indicators, audience validation), per-session sanitizer scope (the 0.7 seam
  pays off), per-caller identity + tag-based tool profiles.
- Optional local JSONL tool-audit log (tool/server/mode/status/duration, never args/results).
- RPM/Copr packaging; Docker image + Docker MCP Catalog ("demo / archive analysis / remote
  LDAP" positioning); Smithery (outcome of the 0.9.0 revisit).
- Upstream the four lib389 patches (`parse_timestamp` dateutil drop, `DirsrvAuditLog.parse_line`
  crash, `_find_attr` case/IndexError, `DSEldif` last-line drop).
- Support learning loop / known-issue explanation workflows (audit 0.8.0 scope, cut for size).
- Live OpenLDAP diagnostics beyond the basic subset — only as a separate product, only on
  proven demand.

## 9. Decisions log

| # | Date | Decision | Choice |
|---|---|---|---|
| 1 | 2026-08-24 | Single release plan location | New tracked `docs/ROADMAP-1.0.md`; prior plans archived under `docs/archive/` |
| 2 | 2026-08-24 | OpenLDAP at 1.0 | Live provider with a small set of **basic, correct, useful read-only tools**, mirroring 389 DS where semantics genuinely match; migration assessment deferred post-1.0 |
| 3 | 2026-08-24 | Write mode | No commitment; investigation task in 0.7 (§7); 1.0 read-only by construction |
| 4 | 2026-08-24 | Remote MCP | Opt-in **single-tenant** streamable-HTTP ships by 1.0 (loopback default, token auth required off-loopback); multi-tenant post-1.0 |
| — | open | Coverage threshold (default 85%), LLM-judge model + nightly cost cap, `execute-ldap-assistant-plan` skill retire-vs-regenerate | — |

## Appendix A — Remote-transport threat-model checklist (0.9 gate)

- Token: audience-bound; expiry enforced; no passthrough of caller tokens upstream;
  static-bearer only for lab use.
- Transport: TLS everywhere off-host (reverse-proxy guidance shipped); never plain HTTP
  off-host; HSTS noted.
- Network: default bind `127.0.0.1`; startup hard-fails on non-loopback bind without auth;
  Origin/Host validation (DNS-rebinding); no CORS wildcard.
- Session: `Mcp-Session-Id` non-guessable; invalidated on restart.
- Resource: request size limits; Timeout/ResponseSize middleware verified active on the HTTP
  path; archive-extraction disk guard noted as remotely triggerable; connection-count bound.
- Privacy: shared pseudonym scope documented as single-trust-domain; stderr redaction verified
  under HTTP; support-bundle scan covers HTTP config; liveness/readiness leak nothing.
- Ops: `doctor` reports transport + auth posture; secrets via `bind_password_file`, not env.

## Appendix B — External references

- [MCP registry versioning](https://modelcontextprotocol.io/registry/versioning) — semver
  recommended; published versions immutable; align `server.json` with the package version;
  prerelease labels for registry-only updates.
- [MCP 2026-07-28 specification](https://blog.modelcontextprotocol.io/posts/2026-07-28-release-candidate/) —
  stateless HTTP core, OAuth 2.1/OIDC-aligned authorization, Tasks extension.
- [FastMCP HTTP deployment](https://gofastmcp.com/deployment/http) — streamable-http transport
  + JWT/bearer auth patterns.
- [OpenLDAP→389 DS migration](https://www.port389.org/docs/389ds/howto/howto-openldap-migration.html)
  and [`openldap_to_ds`(8)](https://www.mankier.com/8/openldap_to_ds).
- [389 DS container deployment](https://www.port389.org/docs/389ds/howto/howto-deploy-389ds-on-openshift.html)
  (`quay.io/389ds/dirsrv`: `DS_DM_PASSWORD`, `DS_SUFFIX_NAME`, `DS_STARTUP_TIMEOUT`, …).
- Write-mode survey sources: see §7.

## Optional local metrics pilot track

- [x] Implement and independently verify disabled-by-default local JSONL activity
  collection, optional session-linked feedback, and offline reporting for all DS
  tools. [Design and evaluation method](METRICS.md);
  [execution evidence](implementation/metrics-exec-plan.md).
- [ ] Before pilot use, compare representative SOS questions with LDAP Assistant
  enabled and disabled in the same client. Set sampling and decision thresholds
  in advance. The initial hypothesis is 50% lower effort including checking,
  correction, retries, and fallback.
- [ ] Review the first three months using usage, reviewed outputs, conservative
  estimated benefit, and continuing investment cost. Narrow, stop, or run a
  bounded follow-up when the evidence does not support continuing.

## Revision log

- **2026-12-08** — Recorded 0.6.0 review coverage, registry validation and live test collection checks.

- **2026-11-06** — Added the optional local metrics pilot track. This is
  separate from LLM scenario calibration and does not change release gates.

- **2026-08-24** — Initial version. Consolidates the archived global audit's release ladder +
  gates (right-sized), the archived improvement plan's Phase 5 backlog (every item mapped to a
  milestone or §8), and the four scope decisions in §9.
