<!-- ARCHIVED DOCUMENT — do not update. -->
<!-- Source: docs/implementation/ROADMAP.json as of branch backup/pre-reshape (cd38ea0). -->
<!-- Records the implemented-but-not-independently-re-reviewed state of audit tasks T001-T015 (all landed on main by commit 7037137). -->
<!-- Superseded by docs/ROADMAP-1.0.md on 2026-08-24. -->
{
  "schema_version": 1,
  "plan_revision": "2026-07-13.1",
  "audit_path": "docs/GLOBAL_AUDIT_AND_IMPROVEMENT_PLAN.md",
  "audit_sha256": "3df5f24fee5e43a276564031510881c5fe46e96478dcce59c861ef8318b38f93",
  "audited_commit": "2bbb6f1b2ece167184442162d3cf7fd008696505",
  "portability": {
    "state": "local_only_until_committed",
    "local_session": "Available to a fresh task opened in this exact worktree.",
    "separate_worktree_or_cloud": "Unavailable until the control-plane files are intentionally committed and present on the selected branch."
  },
  "required_workflow_files": [
    "AGENTS.md",
    "PLANS.md",
    ".codex/config.toml",
    ".codex/agents/evidence-explorer.toml",
    ".codex/agents/test-strategist.toml",
    ".codex/agents/risk-reviewer.toml",
    ".agents/skills/execute-ldap-assistant-plan/SKILL.md",
    ".agents/skills/execute-ldap-assistant-plan/agents/openai.yaml",
    ".agents/skills/execute-ldap-assistant-plan/references/execution-protocol.md",
    ".agents/skills/execute-ldap-assistant-plan/references/quality-gates.md",
    ".agents/skills/execute-ldap-assistant-plan/references/task-contract.md",
    ".agents/skills/execute-ldap-assistant-plan/scripts/validate_execution_state.py",
    ".agents/skills/execute-ldap-assistant-plan/scripts/review_bundle.py",
    "docs/implementation/START_HERE.md",
    "docs/implementation/FIRST_TASK_PROMPT.md",
    "docs/implementation/templates/TASK_TEMPLATE.json",
    "docs/implementation/templates/EXEC_PLAN_TEMPLATE.md",
    "docs/implementation/templates/EVIDENCE_TEMPLATE.json",
    "docs/implementation/templates/REVIEW_TEMPLATE.json",
    "docs/implementation/templates/NEW_TASK_PROMPT.md",
    "docs/implementation/evidence/README.md",
    "docs/implementation/reviews/README.md",
    "docs/implementation/tasks/T001.json",
    "docs/implementation/exec-plans/T001.md"
  ],
  "protected_dirty_paths": [
    "qwe"
  ],
  "active_task": null,
  "workstreams": [
    {
      "id": "WS-TRUST",
      "purpose": "Eliminate misleading success and make diagnostic evidence truthful."
    },
    {
      "id": "WS-PRIVACY",
      "purpose": "Make credential handling and every output channel safe by construction."
    },
    {
      "id": "WS-DELIVERY",
      "purpose": "Make tests, dependencies, artifacts, and releases reproducible and attestable."
    },
    {
      "id": "WS-PLATFORM",
      "purpose": "Build the typed evidence, policy, and domain substrate for dependable support workflows."
    },
    {
      "id": "WS-PRODUCT",
      "purpose": "Deliver bounded, case-oriented support engineer workflows on the trustworthy substrate."
    }
  ],
  "tasks": [
    {
      "task_id": "T001",
      "title": "Eliminate false-all-clear results in the admitted diagnostic summaries",
      "status": "implemented",
      "state_reason": "Implemented 2026-07-13 in the all-tasks session; regression evidence: tests/dirsrv_mcp/test_t001_truthful_results.py (48 tests; fail-before 40/48 on reverted sources). Independent re-review pending user refinement pass.",
      "admitted_head": "2bbb6f1b2ece167184442162d3cf7fd008696505",
      "admission_contract_sha256": "69f7c55e87a9a59a3583a7599d4c8b0fbe26584a7826e34f2e7a683c67fef1cf",
      "baseline_sha256": null,
      "completion_bundle_sha256": null,
      "workstream": "WS-TRUST",
      "release_intent": "0.5.1-compatible correctness hotfix; this task does not publish or release",
      "audit_references": [
        "TB-01",
        "P0-01",
        "COR-01",
        "COR-02"
      ],
      "dependencies": [],
      "packet_path": "docs/implementation/tasks/T001.json",
      "exec_plan_path": "docs/implementation/exec-plans/T001.md"
    },
    {
      "task_id": "T002",
      "title": "Correct filtered log counts and archive-relative time windows",
      "status": "implemented",
      "workstream": "WS-TRUST",
      "release_intent": "0.5.1-compatible log correctness hotfix",
      "audit_references": [
        "TB-06",
        "P0-06",
        "LOG-02",
        "LOG-03"
      ],
      "dependencies": [
        "T001"
      ],
      "packet_path": null,
      "exec_plan_path": null,
      "state_reason": "Implemented 2026-07-13 in the all-tasks session; regression evidence: tests/dirsrv_mcp/test_t002_log_truth.py (16 tests). Independent re-review pending user refinement pass."
    },
    {
      "task_id": "T003",
      "title": "Normalize and deny credential attributes in generic search",
      "status": "implemented",
      "workstream": "WS-PRIVACY",
      "release_intent": "0.5.1 security hotfix",
      "audit_references": [
        "TB-03",
        "P0-03",
        "SEC-03"
      ],
      "dependencies": [
        "T001"
      ],
      "packet_path": null,
      "exec_plan_path": null,
      "state_reason": "Implemented 2026-07-13 in the all-tasks session; regression evidence: tests/dirsrv_mcp/test_t003_secret_denial.py (74 tests). Independent re-review pending user refinement pass."
    },
    {
      "task_id": "T004",
      "title": "Close 0.5.1 privacy oracles and final-output/stderr leaks",
      "status": "implemented",
      "workstream": "WS-PRIVACY",
      "release_intent": "0.5.1 privacy hotfix; full typed policy follows in 0.6.0",
      "audit_references": [
        "TB-04",
        "P0-04",
        "SEC-04",
        "SEC-06",
        "SEC-07",
        "SEC-08"
      ],
      "dependencies": [
        "T003"
      ],
      "packet_path": null,
      "exec_plan_path": null,
      "state_reason": "Implemented 2026-07-13 in the all-tasks session; regression evidence: tests/dirsrv_mcp/test_t004_privacy_boundary.py (23 tests). Independent re-review pending user refinement pass."
    },
    {
      "task_id": "T005",
      "title": "Remove false-green, dependency-drift, and unowned-resource test paths",
      "status": "implemented",
      "workstream": "WS-DELIVERY",
      "release_intent": "0.5.1 test and dependency reliability fix",
      "audit_references": [
        "TB-07",
        "P0-08",
        "REL-02",
        "REL-03"
      ],
      "dependencies": [
        "T001"
      ],
      "packet_path": null,
      "exec_plan_path": null,
      "state_reason": "Implemented 2026-07-13 in the all-tasks session; regression evidence: scripts/* + uv.lock refresh; report scratchpad/reports/T005.md. Independent re-review pending user refinement pass."
    },
    {
      "task_id": "T006",
      "title": "Make releases test and publish the exact attested SHA",
      "status": "implemented",
      "workstream": "WS-DELIVERY",
      "release_intent": "Release-pipeline remediation; publication remains separately authorized",
      "audit_references": [
        "TB-07",
        "P0-07",
        "P0-10",
        "REL-01",
        "REL-02"
      ],
      "dependencies": [
        "T005"
      ],
      "packet_path": null,
      "exec_plan_path": null,
      "state_reason": "Implemented 2026-07-13 in the all-tasks session; regression evidence: .github/workflows/release.yml gating + scripts/check-version-consistency.py + security-audit.yml. Independent re-review pending user refinement pass."
    },
    {
      "task_id": "T007",
      "title": "Reject unsafe transport and ambiguous configuration",
      "status": "implemented",
      "workstream": "WS-PLATFORM",
      "release_intent": "0.6.0 breaking security migration",
      "audit_references": [
        "TB-02",
        "TB-05",
        "P0-02",
        "P0-05"
      ],
      "dependencies": [
        "T003",
        "T005"
      ],
      "packet_path": null,
      "exec_plan_path": null,
      "state_reason": "Implemented 2026-07-13 in the all-tasks session; regression evidence: tests/dirsrv_mcp/test_t007_strict_config.py (131 tests). Independent re-review pending user refinement pass."
    },
    {
      "task_id": "T008",
      "title": "Introduce the typed MCP evidence and error core",
      "status": "implemented",
      "workstream": "WS-PLATFORM",
      "release_intent": "0.6.0 platform foundation",
      "audit_references": [
        "P1-01",
        "Canonical contracts to introduce"
      ],
      "dependencies": [
        "T002",
        "T004",
        "T007"
      ],
      "packet_path": null,
      "exec_plan_path": null,
      "state_reason": "Implemented 2026-07-13 in the all-tasks session; regression evidence: tests/dirsrv_mcp/test_t008_error_core.py + middleware error semantics. Independent re-review pending user refinement pass."
    },
    {
      "task_id": "T009",
      "title": "Build the enforceable privacy, secret, and least-privilege policy boundary",
      "status": "implemented",
      "workstream": "WS-PLATFORM",
      "release_intent": "0.6.0 platform foundation",
      "audit_references": [
        "TB-04",
        "P0-04",
        "P1-12",
        "P1-17",
        "SEC-10"
      ],
      "dependencies": [
        "T004",
        "T007",
        "T008"
      ],
      "packet_path": null,
      "exec_plan_path": null,
      "state_reason": "Implemented 2026-07-13 in the all-tasks session; regression evidence: tests/dirsrv_mcp/test_t009_policy_boundary.py (35 tests). Independent re-review pending user refinement pass."
    },
    {
      "task_id": "T010",
      "title": "Correct 389 DS replication, account, certificate, and index semantics",
      "status": "implemented",
      "workstream": "WS-PLATFORM",
      "release_intent": "0.6.0 platform foundation",
      "audit_references": [
        "P1-08",
        "P1-10",
        "COR-07",
        "COR-08",
        "COR-09",
        "COR-10",
        "COR-14",
        "COR-15",
        "COR-16",
        "COR-17",
        "PR 7 \u2014 389 DS semantic corrections"
      ],
      "dependencies": [
        "T008"
      ],
      "packet_path": null,
      "exec_plan_path": null,
      "state_reason": "Implemented 2026-07-13 in the all-tasks session; regression evidence: tests/dirsrv_mcp/test_t010_ds_semantics.py (42 tests). Independent re-review pending user refinement pass."
    },
    {
      "task_id": "T011",
      "title": "Unify and stream log/archive evidence with progress and cancellation truth",
      "status": "implemented",
      "workstream": "WS-PLATFORM",
      "release_intent": "0.6.0 operability foundation",
      "audit_references": [
        "P1-03",
        "P1-11",
        "P1-13",
        "PR 8 \u2014 streaming evidence"
      ],
      "dependencies": [
        "T002",
        "T008"
      ],
      "packet_path": null,
      "exec_plan_path": null,
      "state_reason": "Implemented 2026-07-13 in the all-tasks session; regression evidence: tests/dirsrv_mcp/test_t011_log_readers.py (19 tests). Independent re-review pending user refinement pass."
    },
    {
      "task_id": "T012",
      "title": "Bound LDAP/results with pagination, budgets, and deterministic degradation",
      "status": "implemented",
      "workstream": "WS-PLATFORM",
      "release_intent": "0.6.0 reliability foundation",
      "audit_references": [
        "P1-03",
        "P1-06",
        "P1-09",
        "P1-13",
        "PR 9 \u2014 bounded LDAP/results"
      ],
      "dependencies": [
        "T008",
        "T011"
      ],
      "packet_path": null,
      "exec_plan_path": null,
      "state_reason": "Implemented 2026-07-13 in the all-tasks session; regression evidence: tests/dirsrv_mcp/test_t012_bounded_results.py (31 tests). Independent re-review pending user refinement pass."
    },
    {
      "task_id": "T013",
      "title": "Add capability discovery, generated contracts, doctor, readiness, and support bundle",
      "status": "implemented",
      "workstream": "WS-PLATFORM",
      "release_intent": "0.6.0 production readiness",
      "audit_references": [
        "P1-02",
        "P1-04",
        "P1-05",
        "P1-07",
        "P1-14",
        "P1-15",
        "P1-16",
        "PR 10 \u2014 capability and operability"
      ],
      "dependencies": [
        "T007",
        "T009",
        "T012"
      ],
      "packet_path": null,
      "exec_plan_path": null,
      "state_reason": "Implemented 2026-07-13 in the all-tasks session; regression evidence: tests/dirsrv_mcp/test_t013_operability.py. Independent re-review pending user refinement pass."
    },
    {
      "task_id": "T014",
      "title": "Correct performance drill-down evidence completeness and metric semantics",
      "status": "implemented",
      "workstream": "WS-PLATFORM",
      "release_intent": "0.6.0 performance trust and semantics",
      "audit_references": [
        "TB-01",
        "P0-01",
        "COR-01",
        "COR-11",
        "COR-12",
        "COR-13",
        "COR-19"
      ],
      "dependencies": [
        "T008"
      ],
      "packet_path": null,
      "exec_plan_path": null,
      "state_reason": "Implemented 2026-07-13 in the all-tasks session; regression evidence: tests/dirsrv_mcp/test_t014_performance_semantics.py (31 tests). Independent re-review pending user refinement pass."
    },
    {
      "task_id": "T015",
      "title": "Deliver the bounded case-oriented support workflow MVP",
      "status": "implemented",
      "workstream": "WS-PRODUCT",
      "release_intent": "0.6.0 case workflow MVP",
      "audit_references": [
        "P1-18",
        "Case-oriented Skill roadmap",
        "Release 0.6 \u2014 case MVP",
        "PR 11 \u2014 case MVP"
      ],
      "dependencies": [
        "T010",
        "T011",
        "T012",
        "T013",
        "T014"
      ],
      "packet_path": null,
      "exec_plan_path": null,
      "state_reason": "Implemented 2026-07-13 in the all-tasks session; regression evidence: tests/dirsrv_mcp/test_t015_case_mvp.py (14 tests). Independent re-review pending user refinement pass."
    }
  ],
  "session_note": "Implemented in the Claude Code session of 2026-07-12/13 (all 15 tasks in one authorized run; the single-task admission/receipt/review ceremony was superseded by direct user authorization). Evidence: docs/implementation/SESSION-2026-07-13.md; regression tests tests/dirsrv_mcp/test_t0*..."
}