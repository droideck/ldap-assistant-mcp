<!-- ARCHIVED DOCUMENT — do not update. -->
<!-- Source: untracked repo-root IMPROVEMENT-PLAN.md (June-July 2026 release-readiness plan; Phases 0-4 complete, Phase 5 strategic list). -->
<!-- Superseded by docs/ROADMAP-1.0.md on 2026-08-24; every still-open Phase 5 item is mapped to a milestone or the parking lot there. -->

# Release-Readiness Improvement Plan

**Goal:** publish ldap-assistant-mcp to MCP marketplaces (official MCP Registry first) in elegant, robust shape.
**Input:** deep multi-dimensional review (June 2026) — core runtime, archive subsystem, all 14 tool modules, security/privacy, tool descriptions, docs, packaging, tests — with every critical/high finding adversarially verified against the code, plus live research of current marketplace submission requirements.

**Verdict in one paragraph:** the product is genuinely good — clean architecture, consistent read-only tool design, a real privacy story, three working modes, and 600+ tests. What blocks release is not design but mechanics: the package cannot be pip-installed (every import goes through a `src.` prefix held together by `sys.path` hacks), a handful of diagnostics silently return wrong "healthy" answers (the worst kind of bug for a diagnostics tool), the documented quickstart doesn't actually load `servers.json`, and several privacy-mode leaks undercut the headline guarantee. All of it is fixable in days, not weeks.

**Status note:** items marked ✅ were already applied during the review session.

---

## Phase 0 — Release blockers (do before any marketplace submission)

> **Status (June 10, 2026): Phase 0 COMPLETE.** All items below implemented and adversarially verified (every 0.2/0.4/0.6/0.7 row probed against lib389/389-ds-base ground truth). 725 non-live tests pass (+204 new regression tests); `uv build` + `twine check` pass; clean-venv `pip install` and `uvx ldap-assistant-mcp` run. The 85 live-only test failures without containers are pre-existing (the `live` marker lands in 1.2); two `test_health.py` tests that previously passed *vacuously* on connection-error dicts now correctly require a live server. Residual follow-ups noted at the end of this section.

### 0.1 Package restructure (CRITICAL, the gating item) — effort: medium ✅
The wheel built today ships flat top-level modules (`config/`, `lib/`, `main.py`, 25 test files) that (a) cannot import — code does `from src.dirsrv_mcp ...` but no `src` package is installed — and (b) squat the generic names `config` and `lib` in site-packages. Every marketplace flow (`uvx ldap-assistant-mcp`) depends on this.

1. Move everything into one distribution package:
   `src/ldap_assistant_mcp/` containing `main.py`, `dirsrv_mcp/`, `openldap_mcp/`, `config/`, `lib/` as subpackages (the existing `src/ldap_assistant_mcp/server.py` becomes e.g. `base_server.py` or `core.py`).
2. Convert all ~187 `from src.X` imports to `from ldap_assistant_mcp.X` (mechanical: `grep -rl "from src\." src | xargs sed -i '' 's/from src\./from ldap_assistant_mcp./g'` plus the few `import src.` forms).
3. Delete `src/__init__.py` and the three `sys.path.insert` hacks (`main.py:9-12`, `dirsrv_mcp/server.py:16-19`, `openldap_mcp/server.py:11-14`).
4. `pyproject.toml`: add `[build-system]` (hatchling or setuptools with explicit `packages.find` + `exclude = ["*.tests*"]`), and
   `[project.scripts] ldap-assistant-mcp = "ldap_assistant_mcp.main:main"`.
5. Move tests out of the package tree (or exclude from wheel) — the 0.3.0 wheel ships ~350 KB of tests.
6. Delete the junk that setuptools auto-discovery would sweep in: `src/config 2/`, `src/dirsrv_mcp 2/`, `src/lib 2/`, `src/ldap_assistant_mcp 2/`, `src/openldap_mcp 2/`, `.github/workflows 2/`, `src/ldap_assistant_mcp.egg-info/`, `build/`, `dist/` (never re-upload the 0.2.0/0.3.0 artifacts).
7. Verify: `python -m build && twine check dist/*`, then in a clean venv: `pip install dist/*.whl && ldap-assistant-mcp --help`-equivalent and `uvx --from dist/*.whl ldap-assistant-mcp`.
8. Update `fastmcp.json` source path + the README install instructions afterward.

### 0.2 Silently-wrong diagnostics (CRITICAL — a diagnostics tool must not lie) ✅ all 9 rows
| Bug | Where | Fix | Effort |
|---|---|---|---|
| `find_unindexed_searches` can never match: lib389 `match()` is line-anchored, pattern `notes=(U|A)` never matches lines starting `[timestamp]`/`{` → always "HEALTHY" | `tools/indexes.py:774` | unanchored pattern (`.*notes=[A-Z,]*(U\|A)`) or iterate `readlines()` with `re.search`; add regression test with a real `notes=U` fixture line | small |
| Same tool, second independent bug: time filter compares epoch cutoff (~1.78e9) to lib389 `get_time_in_secs()` which returns seconds-since-midnight (0–86399) → every line discarded | `tools/indexes.py:779` | parse line timestamps via `access_log.parse_timestamp()` and compare datetimes; reject invalid `time_range` explicitly | small |
| Disk findings can never fire: reads `disk_entry["percent"]`/`["avail"]` but lib389 emits `use%`/`available` → full disk reports `usage_percent=0`, healthy | `tools/health.py:1224` (+ duplicate parsing in `performance.py`) | read `use%`/`available`; extract shared dsDisk parser into `src/lib`; unit-test with a real dsDisk sample | trivial |
| Certificate expiry check calls nonexistent `NssSsl.get_server_cert()` → always AttributeError (swallowed), "no certificates found" forever | `tools/health.py:1295` | use `NssSsl.list_certs()` + `get_cert_details()` or reuse lib389 `_lint_certificate_expiration()`; fix strptime format | small |
| `run_healthcheck`/`list_healthchecks` silently omit ALL backend lint checks (`Backends` collection has no `_lint_*` on itself; they live on children via `lint_list()`) | `tools/health.py:216` | switch discovery to the lib389 DSLint API (`obj.lint_list()` recursion, as `dsctl healthcheck` does); error on check specs that match nothing (today: typo → "HEALTHY, 0 checks passed") | medium |
| SOS healthcheck parser matches a format `dsctl` never emits → real findings parse to `passed=True` | `archive/healthcheck_parser.py:15` | rewrite for the real multi-line block format (`[N] DS Lint Error: CODE` / `Severity:` / `Details:` / `Resolution:`); only report `passed` on an explicit pass phrase | small |
| `time_range` filtering broken for ALL traditional log formats (lexicographic compare of `[28/Jan/2024...]` vs `"2024-01-01"` → end bound filters everything) | `tools/logs.py:199` | parse per-format timestamps to datetimes (`%d/%b/%Y:%H:%M:%S`, `%Y%m%d%H%M%S`, ISO) | medium |
| Offline/archive replication detection: DSEldif attr lookups are case-sensitive but real entries use `nsDS5ReplicaRoot` camelCase → replication always `enabled: false` on real instances | `tools/config.py:188`, `dse_utils.py` | make the patched `_find_attr` case-insensitive (fixes every offline tool at once); derive role from type+flags (3=supplier, 2+flags1=hub, 2+flags0=consumer) | small |
| `parse_access_log(result_code=N)` returns mostly unrelated non-RESULT lines (filter passes entries with no `err` field) | `tools/logs.py:488` | skip entries without `err` when `result_code` is set | trivial |

### 0.3 Broken documented quickstart — effort: trivial ✅ (fastmcp.json fixed; README updated)
`fastmcp.json` put `env` at top level where FastMCP silently ignores it → `LDAP_SERVERS_CONFIG` never set, server silently falls back to env-only config. Moved into `deployment.env`. Residual: the `./servers.json` relative path resolves against the client's CWD — document absolute paths (done in README) and consider resolving relative to the config file.

### 0.4 Config-load failures silently swallowed — effort: small ✅
`server.py:174` wraps `load_config` in `except Exception: warning`. A typo'd path, malformed JSON, or one bad `tool_timeout` value discards ALL servers and silently boots a phantom `localhost:389 / cn=Directory Manager` fallback — invisible on stdio transport. **Fix:** if `config_path` or `LDAP_SERVERS_CONFIG` was explicitly set, re-raise with the file path and parse error; keep env fallback only for the truly unconfigured case. Add loader negative tests (malformed JSON, missing keys, bad port — none exist today).

### 0.5 Secrets in the public repo — effort: small, **do this first** ✅ (files untracked via `git rm --cached`; history audit found only TestPassword123/Secret.123 placeholders — nothing real to rotate; CI generates its own configs)
`tests-servers.json`, `tests-local-servers.json`, `dev.fastmcp.json` are **tracked in git** (`.gitignore` doesn't apply to tracked files) and contain bind passwords that do *not* all match the public `Secret.123` placeholder.
1. **Rotate any real credentials now** — history retains them even after removal.
2. Scrub tracked copies to placeholders, or `git rm --cached` + rename CI fixtures (CI references `tests-servers.json` in `pytest.yml` — have CI generate it, as the container jobs already do).
3. ✅ `.gitignore` now covers `demo-servers.json`, `*-servers.json`, `build/`, `dist/`.
4. Before publishing artifacts: verify sdist/wheel exclude every `*-servers.json` / `*.fastmcp.json`.

### 0.6 Privacy-mode leaks (the product's headline guarantee) ✅ all rows
| Leak | Where | Fix | Effort |
|---|---|---|---|
| `run_monitor` SAFE_MONITOR_KEYS includes `connection` (bind DN + client IP of every open connection) and `backendmonitordn` | `tools/monitoring.py:27` | ✅ removed both keys | trivial |
| `userPassword` hashes & credentials returned by user/group/search tools when sensitive-data mode is on | `tools/users.py:263`, `groups.py:51`, `search.py` | strip `ALWAYS_REDACT_ATTRIBUTES` unconditionally in both modes — credential hashes are never diagnostically useful | small |
| `compare_dse_configs` emits `nsslapd-rootpw` / `nsds5ReplicaCredentials` hashes when privacy off (they always differ → always shown) | `tools/archive.py:45` | redact `ALWAYS_REDACT_ATTRIBUTES` inside `_compare_ldif_entries` regardless of mode | trivial |
| Mapping-tree DNs leak suffixes through privacy mode (`cn="dc=acme,dc=com",cn=mapping tree,cn=config` ends in `,cn=config` → kept clear) | `tools/archive.py:129` | special-case mapping-tree DNs: sanitize the suffix-bearing RDN | small |
| Resources raise `ResourceError(f"...{exc}")` — raw lib389 text (URIs, bind DNs) bypasses the sanitizer | `server.py:432,479` | route through sanitizer before raising; add live-mode guard | trivial |
| `analyze_error_log.common_patterns` carries raw error text; ad-hoc scrub misses bare usernames, 2-label hostnames, paths | `tools/logs.py:39` | run through `mcp.sanitizer.sanitize_text()` instead of the two ad-hoc regexes | small |
| Debug+privacy: traceback emitted verbatim, defeating the scrub on `error` | `error_utils.py:59` | sanitize or omit traceback when privacy on | trivial |
| `list_replication_conflicts` per-entry `error` strings never sanitized | `replication.py:791,808` | sanitize in `_sanitize_replication_result` | trivial |
| Sanitizer maps are unbounded process-global dicts (the documented `_MAX_MAPPING_SIZE=10000` cap **does not exist in the code**) | `lib/privacy.py:492` | implement the cap with oldest-half eviction | small |
| Count-oracle: in privacy mode `search_users_by_attribute` still executes arbitrary substring filters and returns exact counts → attribute values extractable character-by-character | `users.py:219` | disable in privacy mode (match `ldap_search`) or allowlist attrs + reject wildcards | small |
| Same oracle via `analyze_*_log(pattern=...)` `matched_count` | `logs.py:1064` | reject `pattern` in privacy mode or allowlist | small |

### 0.7 Robustness of the connection path — effort: small ✅ (new `tls_verify` config field + `LDAP_TLS_VERIFY`/`LDAP_CONNECT_TIMEOUT` env vars, documented in README)
- **No LDAP network timeout anywhere**: a hung/unreachable server blocks a worker for the OS TCP timeout; `TimeoutMiddleware` *cannot* cancel sync work (verified: in FastMCP 2.13 sync tools run inline — one hung call stalls the whole server). **Fix:** `ldap.set_option(ldap.OPT_NETWORK_TIMEOUT, …)` (+ `OPT_TIMEOUT`) before `ds.open()` in `connection.py:296`; correct the TimeoutMiddleware docstring.
- `ResponseSizeMiddleware` doesn't guard `structured_content` — the channel modern clients actually read (`middleware.py:103`). Replace oversized results with a small valid payload (`{"error": "response too large", "truncated": true, "hint": …}`).
- `connect()` raises builtin `ConnectionError` / `KeyError` whose carefully-written guidance gets eaten by `mask_error_details` → clients see a generic error (`connection.py:299`, `:178`). Raise `ToolError` subclasses instead. Same for unknown server names in `require_live_server` (currently silently returns!).
- Remote LDAPS does **no enforced certificate verification** (falls back to `/etc/openldap/ldap.conf` policy). Default to `OPT_X_TLS_REQUIRE_CERT_HARD` for remote `ldaps://` with an explicit opt-out config field, and document it (`connection.py:284`).

### 0.8 pyproject metadata + test collection — effort: small ✅ (applied)
License (`GPL-3.0-or-later`), authors, URLs, classifiers, keywords added; `requires-python` relaxed to `>=3.11` (no 3.12+-only syntax in the codebase — **verify with the CI matrix in 1.2 before release**); `testpaths` now include `src/lib/tests` and `tests/eval` (22 previously-dead tests). The `[build-system]`/`[project.scripts]` part lands with the restructure (0.1). Follow-up applied: `python_files` now also matches `run_eval.py` (the 3 eval tests collected 0 items before — `test_*.py` never matched the filename).

### Phase 0 residual follow-ups (non-blocking, discovered during implementation)
- `find_unindexed_searches` supports traditional access logs only; JSON-logging instances report 0 (JSON notes handling exists in `analyze_access_log`, which now parses the real `notes` array-of-objects format from accesslog.c). Rotated logs are also not scanned by this one tool.
- Replication **agreement** RDNs embedding hostnames (`cn=meToProd2.acme.com,cn=replica,...`) remain clear text in archive privacy mode — fits the Phase 3 sanitizer-hardening item.
- A successfully parsed config with an **empty** `servers` list still silently falls back to the env phantom server (0.4 covered load *failures* only).
- `exclude_checks` specs that match nothing are silently ignored (only `checks` errors).
- lib389 bugs worked around (worth upstreaming): `DirsrvLog.parse_timestamp()` drops minutes/seconds with current dateutil; `DirsrvAuditLog.parse_line()` crashes; `DSEldif._find_attr` is case-sensitive and IndexErrors on valueless attributes.

---

## Phase 1 — Pre-marketplace polish

> **Status (July 1, 2026): Phase 1 COMPLETE.** All 1.1–1.5 items implemented.
> 757 non-live tests pass (`pytest -m "not live"`, +58 new); ruff (`F`,`E9`) clean;
> `uv build` + `twine check` pass; clean-venv wheel install + console-script smoke
> test pass. Bonus fix discovered while testing: lib389 `DSEldif.__init__` drops
> the last line of dse.ldif when the file has no trailing blank line (silently
> losing the last attribute of the last entry) — patched in `dse_utils.py`
> alongside the `_find_attr` patch; worth upstreaming with the others.

### 1.1 Operational visibility — effort: small ✅
- ✅ **Logging handler**: `configure_package_logging()` in `core.py` attaches a stderr `StreamHandler` to the `ldap_assistant_mcp` logger tree at server creation (idempotent); INFO default, DEBUG when `LDAP_MCP_DEBUG` or settings.debug. `DirSrvMCP`/`OpenLDAPMCP` loggers renamed under the tree (`ldap_assistant_mcp.DirSrvMCP`).
- ✅ **Server-level `instructions`** now ships by default (condensed tool_navigator: modes, privacy default, entry tools, server-name stability).
- ✅ Package version reported to clients (`version=` kwarg from `importlib.metadata`; exposed as `ldap_assistant_mcp.__version__`).

### 1.2 CI/CD — effort: medium ✅
- ✅ **Fast no-container job** (`lint-build-test` in pytest.yml): `ruff check src tests` (F/E9 in pyproject; the sweep removed 26 dead imports/vars) + `pytest -m "not live"` + `python -m build` + `twine check` + clean-venv wheel install & console-script smoke test.
- ✅ Python **matrix (3.11/3.12/3.13)** on the fast job.
- ✅ `live` pytest marker registered in pyproject; applied module-level to the 8 fully-live test files and per-test in test_privacy.py/test_anonymous.py (10 files total); `pytest -m "not live"` documented in docs/TESTING.md quick start (757 pass, 0 fail without containers).
- ✅ Tag-triggered **release workflow** (`release.yml`): build + tag/version consistency check → PyPI trusted publishing (environment `pypi`, OIDC) → `mcp-publisher publish` via GitHub OIDC (auto-skips until `server.json` lands in Phase 2). One-time setup: PyPI trusted publisher + GitHub `pypi` environment.
- ✅ `.github/dependabot.yml` (pip + actions, weekly). fastmcp pinned `>=2.13,<3` in pyproject and mirrored in fastmcp.json. `requirements.txt` → `-e .[dev]` (pyproject is the single source); container CI jobs install `/mcp` non-editable (read-only mount).
- ✅ `actions/setup-python@v5` (checkout bumped to v5 as well).

### 1.3 Archive/offline robustness — effort: small each ✅
- ✅ Decompression-bomb guard: `_check_archive_size()` sums `member.size` before `extractall` (20 GB / 500k-member caps) and checks `shutil.disk_usage` with a 1 GB free-space margin.
- ✅ `archive_path` + `logs_path` combo: `ArchivePaths` is None-safe (all dirs Optional) and `detect_archive_layout` precedence fixed — archive_path is scanned, explicit config/logs paths override the discovered dirs; `get_dse_ldif_path` raises a clear error for logs-only archives.
- ✅ Extraction cache keyed by `(realpath, mtime_ns, size)` under a `threading.Lock` (single extraction for concurrent calls; re-extract on modified archive); plain `.tar` and extension-less tarballs accepted via `tarfile.is_tarfile()`.
- ✅ `compare_dse_configs`: DNs matched after `normalize_dn` (ldap.dn parse — handles case + mapping-tree RDN quoting variants) and attribute names compared case-insensitively; original spellings kept for display.
- ✅ `analyze_archive`: `_select_healthcheck_file()` prefers `dsctl_{instance}_healthcheck` matching the selected serverid (with/without `slapd-` prefix) over `hc_files[0]`.
- ✅ JSON log parsing: `_read_json_log_entries()` streams line-by-line with per-line try/except; malformed/blank lines counted in a `malformed_lines` result key; lib389 `parse_log()` no longer used.
- ✅ Log memory: `_read_log_lines` is a generator (rotated globs sorted chronologically, current file last); `slow_ops` bounded by a top-20 heap (`_TopNHeap`); JSON access path honors `include_archived_logs`; error/audit tools explicitly document current-file-only reading.

### 1.4 Tool-contract consistency — effort: trivial each ✅
- ✅ `ldap_search` limit schema said `le=10000` but code caps at 1000 — schema now matches behavior.
- ✅ Live `get_backend_configuration` now uses replication's `_role_to_string` — both paths emit `supplier`/`hub`/`consumer`.
- ✅ `analyze_index_configuration` now counts "absent `nsSystemIndex` ⇒ user index" in both live and offline paths, matching `list_indexes`.
- ✅ `(x or "")` guards: replication `enabled`, live `list_plugins` plugin sort/enabled.
- ✅ `get_cache_statistics` ZeroDivisionError when all backend monitors fail.
- ✅ Idle-server false alarm: global DB-cache finding gated on `tries > 1000` like the entry-cache path.
- ✅ `run_monitor` error path returns `format_tool_error` dict (sanitized in privacy mode) instead of raising raw lib389 text.
- ✅ Whitespace/wildcard-only search terms rejected with a clear ToolError (`_normalize_search_term`, also collapses `**` runs) in `search_users_by_name`/`search_users_by_attribute`.
- ✅ `ldap_search` uses async `search_ext(sizelimit=cap)` + result loop — partial results survive `SIZELIMIT_EXCEEDED` and the response carries `truncated: true`. `list_active_users`/`list_locked_users` (and their privacy counts) cap the per-user status scan at 1000 entries with explicit `users_scanned`/`scan_capped` result keys.
- ✅ Dead code removed: `_check_connection_limits`/`_check_threads` (health.py), unused `create_privacy_error` import (config.py), `src/.../lib/ldap_utils.py`, `format_tool_result`. (`UNINDEXED_SEARCH_PATTERN` is *used* since the 0.2 fix — kept.) Plus 26 ruff F401/F841 findings across src+tests.
- ✅ dse_utils: `attr::` base64 LDIF values decoded to text (invalid base64 kept as-is).

### 1.5 Tests worth adding (highest value only) ✅
1. ✅ Regression tests for every 0.2 bug — landed with Phase 0 (test_phase0_*.py).
2. ✅ `config/loader.py` negative suite — landed with Phase 0 (test_phase0_config_loader.py).
3. ✅ Middleware runtime behavior (test_middleware_runtime.py): timeout actually cancelling a slow async tool, structured-content replacement + text truncation through a real client, logging start/end/error records (type-only, no message text).
4. ✅ Privacy regression — landed with Phase 0 (test_privacy_gaps.py: run_monitor SAFE keys / no `connection`/`backendmonitordn`; agreements labels; test_phase0_privacy.py: archive compare redacts rootpw).
5. ✅ `src/lib` units: tests/lib/test_result_formatter.py + test_datetime_utils.py (value_utils already covered).
6. ✅ OpenLDAP stub: startup WARNING declaring it experimental (bypasses privacy/middleware) + smoke tests (tests/openldap_mcp/test_openldap_stub.py: constructs, exactly two tools, describe_connection works offline, registry wiring). Removal/hiding decision remains Phase 3.

Phase 1 additionally added tests/dirsrv_mcp/test_phase1_improvements.py — regression coverage for every 1.1/1.3/1.4 change (version reporting, logging idempotence, bomb guards, cache re-keying, .tar support, path precedence, DN/attr-normalized compare, healthcheck selection, malformed-line counting, top-20 heap, role vocabulary, index counting, empty-term rejection, run_monitor errors, base64 decode, ldap_search truncation flag, DSEldif last-line patch).

---

## Phase 2 — 0.5.0 release blockers (contract & privacy honesty)

> **Source (July 1, 2026):** adversarial verification of the release planning report — see
> `ldap_assistant_mcp_release_planning_report_CRITICAL_REVIEW.md`. Every item below is
> confirmed against HEAD `befb717` with line-level evidence. These were previously parked
> in "Phase 3 — Strategic" but they are documented-behavior lies or headline-guarantee gaps,
> so they move ahead of any public publish. Total effort: ~1–2 days.
>
> **Status (July 1, 2026): Phase 2 COMPLETE.** All 2.1–2.4 items implemented.
> 811 non-live tests pass (+56 new in test_phase2_blockers.py + openldap gate tests);
> ruff clean; `python -m build` + `twine check` pass at 0.5.0. Implementation notes:
> unknown finding-metadata string values are pattern-scrubbed via `sanitize_text`
> (same strength as the free-text fields) rather than blanket-redacted, numerics/bools
> kept, structured values redacted; backend sanitizers keep numerics and redact all
> other unvetted keys. IPv6 matching requires `::` or the full 8-group form (keeps
> timestamps/MACs out); 4-component version strings over-redact as IPs by design.

### 2.1 Config contract honesty — effort: small
- **`LDAP_IS_OFFLINE` is documented but never parsed** (`core.py:297-353` vs README `Configuration` table): an env-configured "offline" server behaves as live and will attempt binds. Implement it in `from_env()` mirroring the JSON-loader invariants (`loader.py:311-319`): offline requires `LDAP_IS_LOCAL=true` + `LDAP_SERVERID`, else a clear config error. Add tests for both paths.
- **`LDAP_AUTH_METHOD` silently degrades**: enum accepts `simple/anonymous/sasl_gssapi/sasl_digest_md5/sasl_external` but `connect()` implements only the first two — the three `sasl_*` values fall into the generic else branch and do a simple bind with password defaulting to `""` (`connection.py:366-408`). Reject unimplemented values with a clear error naming what IS supported; document that LDAPI/SASL-EXTERNAL is keyed off `use_ldapi`, not `auth_method`.
- **`LDAP_PORT=abc` crashes startup with a bare `ValueError`** (`core.py:310`; enum parse at `:313-315` same problem). Wrap env parsing in the same clear config-error style the JSON path already has (`loader.py:281-287`).
- **Edge case**: a programmatic `ServerConfig(is_offline=True)` without `serverid` bypasses the offline early-return (it lives inside the `is_local and serverid` branch, `connection.py:321`) and falls through to a live `ds.open()`. Check `is_offline` before that branch.

### 2.2 Privacy blockers — effort: small
- **IPv4/IPv6 redaction in `sanitize_text`** (`privacy.py:326-352`): no IP regex exists anywhere in the package; bare IPs pass through in privacy mode. For a "privacy-first" headline this is the #1 gap. Add redaction + tests (bare, bracketed, in URLs, IPv6 literals).
- **Fail-open pass-throughs**: `_sanitize_backend`'s `else: result[key] = value` (`tools/config.py:104-105`) and the finding-metadata else branch (`privacy.py:395-397`) leak unrecognized keys raw. Flip to deny-by-default; add a regression test that introduces a fake new sensitive key and proves it's redacted. (Correction to the old Phase 3 wording: monitoring's `SAFE_MONITOR_KEYS` and `describe_servers` are already fail-closed allowlists and cn=config output is blanket-redacted — allowlists are the *good* pattern here; the fail-open else branches are the bug.)
- **Startup WARNING when `expose_sensitive_data=True`**: today only a generic INFO init line mentions privacy mode (`dirsrv_mcp/server.py:154-160`). Emit an explicit WARNING, with a test.

### 2.3 OpenLDAP posture — decision + trivial code
`LDAP_PROVIDER=openldap` selects the stub unconditionally (`main.py:27,76-81`), and the stub **bypasses the privacy sanitizer and middleware** (self-declared, `openldap_mcp/server.py:32-36`). Mitigation already in place (Phase 1.5.6): startup WARNING, 2-tool pin, 4 tests, "experimental" labels in README/TOOLS.md. For a public release that's still too discoverable for a sanitizer-bypassing path:
- Gate it behind an explicit opt-in, e.g. `LDAP_MCP_EXPERIMENTAL_OPENLDAP=true`; without it, `LDAP_PROVIDER=openldap` errors with guidance. Keep code + tests.
- README: drop OpenLDAP from the capabilities/platforms tables; one line — "OpenLDAP provider code exists experimentally (opt-in flag, no privacy guarantees) and is not part of the support contract."
- Exclude OpenLDAP from `server.json` and all directory listings.

### 2.4 Version & posture bump — effort: trivial
- `pyproject.toml` 0.4.0 → 0.5.0; add a `[0.5.0]` CHANGELOG section (none exists yet); update the README badge.
- Reword the README notice ("Experimental Project … Not production-ready", also repeated twice lower down) to beta framing: read-only 389 DS diagnostics suitable for evaluation and internal troubleshooting; tool schemas/output formats/config fields may change before 1.0.0.

### Already done — do NOT redo (report was stale here)
- ✅ Release workflow exists (`release.yml`): tag `v*` → build + version check → PyPI trusted publishing → `mcp-publisher` GitHub-OIDC registry publish (self-skips until `server.json` lands).
- ✅ Eval suite runs in CI (`run_eval.py` registered in pyproject `python_files`, collected by the pytest matrix job).
- ✅ Support matrix (Linux primary / macOS / Windows-via-WSL2) already in README Prerequisites.
- ✅ `mcp-name` registry token in README; validator behavior confirmed against the official registry repo.

---

## Phase 3 — Support-engineer docs & workflow (the MVP polish)

> The 0.5.0 target user is a **389 DS support engineer** triaging live instances and SOS
> reports. Phase 2 makes the server honest; this phase makes it *usable on day one* —
> nice docs, obvious entry points, clean error-driven workflow. ~1–2 days.
>
> **Status (July 1, 2026): Phase 3 COMPLETE, including the 3.5 stretch.**
> 3.1 README restructured (uvx-first install, four-modes table, "first questions
> to ask", tool groups, playbook links; all relative links verified). 3.2 both
> ship-with-0.5.0 playbooks written (`docs/playbooks/archive-sos.md`,
> `install-troubleshooting.md`) with dsctl/dsconf commands verified against
> lib389's CLI parsers and archive layouts verified against `loader.py`.
> 3.3 `docs/RELEASE.md` (sdist `only-include` hygiene check, PKG-INFO mcp-name
> check). 3.4 the 8 routing cases added — three exposed real description gaps
> (`analyze_archive` lacked "SOS report" in its lead line, `get_replication_status`
> lacked "broken", `get_performance_summary` lacked "slow"), descriptions fixed,
> eval at 92% (36/39; 3 failures pre-existing). 3.5 `try_instead` shipped:
> per-tool alternatives mapping in `connection.py` (`OFFLINE_ALTERNATIVES`),
> rendered into `LiveServerRequired` messages, surfaced by `format_tool_error`,
> and added to archive-on-live + logs-on-remote rejection dicts (audit-log tools
> intentionally get none — no remote equivalent exists). 15 new tests in
> `tests/dirsrv_mcp/test_phase3_workflow.py` incl. a rot guard that every
> suggested/mapped name is a registered tool.

### 3.1 README restructure — effort: small
Reorder around the support-engineer path: what it is → beta note → supported provider (389 DS) → install via `uvx` from PyPI → `servers.json` config → the four modes (live/local/offline/archive) → privacy mode → **"first questions to ask"** (maps to `first_look`, `archive_investigation`, `tool_navigator`) → tool groups linking TOOLS.md → troubleshooting → registry links.

### 3.2 Admin playbooks — effort: medium (flagship item)
Create `docs/playbooks/`, each: user symptom → first tool → follow-up tools → expected findings → what the tool cannot know → safe manual `dsctl`/`dsconf` commands to verify.
- **Ship with 0.5.0 (the differentiator):**
  - `archive-sos.md` — "Summarize this SOS report before I open the case": `analyze_archive` → `validate_configuration` → `analyze_error_log`/`analyze_access_log` → `compare_dse_configs` against a known-good baseline.
  - `install-troubleshooting.md` — python-ldap build deps per distro, WSL2, `uvx` quirks, `servers.json` path resolution.
- **Fast-follow (0.5.x, brief versions acceptable):** `replication.md`, `performance.md`, `privacy-mode.md`, `offline-instance.md`.

### 3.3 Release checklist — effort: trivial
`docs/RELEASE.md`, corrected for what already exists (release.yml automates publish on tag). Manual pre-tag steps only: bump version (pyproject + badge + `server.json` lockstep), CHANGELOG, `pytest -m "not live"` + eval green, sanitizer/privacy tests green, clean-host `uvx ldap-assistant-mcp` smoke test, verify the `mcp-name` token survives into the PyPI long description, tag → verify registry listing.

### 3.4 Release-critical eval cases — effort: small
Add the 8 routing cases to `eval_dataset.json` (they gate automatically via CI): "what's wrong with my servers" → `first_look`; "investigate SOS report" → archive tools; "replication broken" → replication tools; "performance slow" → performance tools; "privacy: list locked users" → count-only; "offline: list users" → live-required error; "archive: run monitor" → live-required error; "unindexed searches" → `find_unindexed_searches`.

### 3.5 Mode errors that teach the workflow — effort: small (stretch for 0.5.0)
`LiveServerRequired` explains what the mode supports in prose (`connection.py:533-552`) but never names alternative tools, and `format_tool_error` has no mode-error shape (`error_utils.py:31-70`). Add `try_instead: [tool, …]` to mode/permission errors (e.g. archive + `get_replication_status` → suggest `analyze_archive`, `compare_dse_configs`, `analyze_error_log`). Single biggest "clean workflow" win for LLM clients; ship in 0.5.0 if time allows, else first 0.6 item.

---

## Phase 4 — Publish 0.5.0 (revised marketplace playbook)

Ecosystem facts verified against official sources (July 1, 2026) — see the critical review §6.

1. **One-time setup**: PyPI trusted publisher + GitHub `pypi` environment (release.yml:6-11 documents this); re-confirm `ldap-assistant-mcp` is still unclaimed immediately before tagging.
2. **`server.json`** at repo root (the one artifact release.yml is waiting on, `release.yml:82-90`): schema `2025-12-11` **verified** to accept `registryType: pypi`, `runtimeHint: uvx`, `format: filepath`, `isSecret`; name `io.github.droideck/ldap-assistant-mcp`; env vars `LDAP_SERVERS_CONFIG` (filepath), `LDAP_BIND_PASSWORD` (isSecret), `LDAP_MCP_EXPOSE_SENSITIVE_DATA`, `LDAP_MCP_DEBUG`, `LDAP_CONNECT_TIMEOUT`. No OpenLDAP mentions. Validate against the schema before tagging.
3. **Tag `v0.5.0`** → release.yml does build → PyPI → MCP Registry. Do not build new automation.
4. **Post-publish verification**: registry search result, clean-host `uvx` smoke test, one MCP client configured from the PyPI package (not editable checkout).
5. **Glama** (should, trivial): `glama.json` `{"$schema": "https://glama.ai/mcp/schemas/server.json", "maintainers": ["droideck"]}` — schema verified, `maintainers` is required.
6. **mcp.so / PulseMCP** (optional): manual submissions after publish; same short description + install command everywhere; no repo artifacts.
7. **Smithery — DEFER** (revised from "should"): current official docs offer only hosted-URL servers or MCPB bundles; the `smithery.yaml` stdio `startCommand` flow is no longer documented. Python + compiled `python-ldap` + local-file access make MCPB a poor fit. Revisit only when a remote/HTTP mode ships.
8. **.mcpb / Anthropic desktop-extension directory: skip** (unchanged rationale — Node-only Desktop runtime, compiled C extension, wrong audience).
9. **Docker / Docker MCP Catalog: later** — position as "demo / archive analysis / remote LDAP" only; LDAPI sockets and local instance paths don't containerize well.
10. **Community files for listing quality**: `SECURITY.md` (GitHub private vulnerability reporting) and `CODE_OF_CONDUCT.md` — neither exists yet; "Data handling" README statement ✅ already added.

---

## Phase 5 — Strategic (post-0.5.0 → 1.0)

Ordered roughly by 1.0-contract impact:

- **Structured output schemas** for the ~12 major diagnostic tools (`first_look`, `run_healthcheck`, replication trio, `get_performance_summary`, `analyze_*_log`, archive trio, `list_servers`): today zero output schemas exist — all 42 tools return untyped `Dict[str, Any]`. Common envelope (`type`/`server`/`mode`/`privacy_mode`/`summary`/`findings[]`/`limitations`/`next_steps`) unlocks diagnostic-quality evals, client UIs, and a compatibility policy. The defining 0.8.x work.
- **Golden SOS/archive fixtures** + baseline comparison ("compare this SOS to known-good"), timeline reconstruction, change correlation — stabilizes the differentiator; enables `build_archive_case_summary`.
- **LDAPI path discovery**: `connection.py:332` hardcodes `ldapi://%2Fvar%2Frun%2Fslapd-{serverid}.socket`; a custom `nsslapd-ldapifilepath` breaks connections. Use lib389 `Paths(serverid).ldapi` with legacy fallback + tests. (Default RHEL/Fedora paths work today, hence not a 0.5.0 blocker.)
- **Sanitizer hardening round 2**: generalize the FQDN heuristic (free-text path matches only a fixed ~16-TLD allowlist, `privacy.py:344-348`; the attribute-value path is already generic), cap scanned bytes per `sanitize_text` call, keep the ReDoS validator as defense-in-depth (consider a wall-clock guard for user regexes over large logs).
- **Timeout polish**: env path already clamps to ≥1.0 with safe fallback and middleware caps per-tool at max — remaining: upper bounds, and clamps in the JSON `_coerce_float_setting` path (`loader.py:382-389`).
- **fastmcp 2.x/3.x strategy**: pyproject allows `>=2.13,<4` but CI only exercises the lockfile pin — either add a 3.x CI leg or narrow the range; document in DEVELOPMENT.md.
- **Resource model beyond live cn=config**: only two resources exist, both live-guarded (`server.py:474,502`); add archive/log/playbook resources that work offline and follow privacy mode.
- **Eval: diagnostic quality**, not just routing — expected finding class/severity/next-step per case; sanitized support-case fixtures.
- Optional local JSONL audit log (tool, server, mode, status, duration — never args/results); RBAC-like tool-tag profiles for regulated environments.
- Remote/HTTP (Streamable) mode — unlocks Smithery, hosted demos, Docker catalog.
- RPM/Copr packaging exploration; Docker image; OpenLDAP reassessment (after 389 DS 1.0); upstream the four lib389 patches (`parse_timestamp` dateutil drop, `DirsrvAuditLog.parse_line` crash, `_find_attr` case/IndexError, `DSEldif` last-line drop).

---

## Scorecard

| Dimension | Grade | One-liner |
|---|---|---|
| Architecture & code organization | A− | Clean module split, consistent registration pattern, good shared libs |
| Tool descriptions / agent UX | B+ → A− ✅ | 33/44 already good; user/group/search rewritten, instructions added |
| Privacy design | B | Right idea, strong default; ~10 concrete leak paths to close (0.6) |
| Correctness of diagnostics | C+ | 8 silently-wrong results (0.2) — unacceptable for the category, all fixable |
| Robustness (timeouts, memory, errors) | B− | No network timeout, whole-file log reads, masked guidance errors |
| Docs | B+ → A− ✅ | Accurate and rich after fixes; quickstart was broken (fastmcp.json) |
| Packaging / distribution | F → C | Unshippable wheel; metadata fixed ✅, restructure (0.1) pending |
| Tests | B | 600+ tests, good archive/privacy coverage; eval+lib suites were dead, no live marker, loader/middleware gaps |
| Security posture | B− | No TLS enforcement on remote LDAPS, tracked password files, good tarball/path hygiene otherwise |

**Suggested sequencing (original, June 2026):** 0.5 (secrets, 1 h) → 0.1 (restructure, 1 day) → 0.2 (diagnostics, 1–2 days) → 0.4/0.6/0.7 (robustness+privacy, 1–2 days) → 1.2 (CI, ½ day) → marketplace artifacts (½ day) → release 0.5.0 to PyPI + registry. *(Phases 0–1 completed as of July 1, 2026.)*

**Current sequencing (July 1, 2026, post-critical-review):**
Phase 2 (contract + privacy blockers, 1–2 days) → Phase 3 (README + archive-SOS & install playbooks + RELEASE.md + eval cases, 1–2 days; 3.5 stretch) → Phase 4 (`server.json` + one-time PyPI setup, then tag `v0.5.0` and let release.yml publish, ½ day) → verify listing + `uvx` smoke test → announce. **0.5.0 shippable in under a week.** Phase 5 begins the 0.6→1.0 contract-stabilization ladder (structured outputs and SOS fixtures first).
