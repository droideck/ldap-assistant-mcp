"""Explicit, reviewable classification and evidence extraction rules."""

from __future__ import annotations

from .events import ERROR_CODES

CATEGORIES = {
    'configuration': {'get_server_configuration', 'list_plugins', 'get_backend_configuration',
                      'validate_configuration', 'list_indexes', 'analyze_index_configuration'},
    'logs': {'parse_access_log', 'parse_error_log', 'parse_audit_log', 'analyze_access_log',
             'analyze_error_log', 'analyze_audit_log', 'find_unindexed_searches',
             'inspect_log_coverage', 'correlate_incident_window', 'investigate_slow_searches'},
    'comparison': {'compare_dse_configs', 'compare_server_configurations'},
    'archive_intake': {'analyze_archive'},
    'evidence_handoff': {'collect_case_snapshot', 'render_case_packet'},
    'metrics_administration': {'get_metrics_activity', 'record_metrics_feedback'},
    'other_diagnostics': {'list_servers', 'server_health', 'first_look', 'list_healthcheck_errors',
                          'list_healthchecks', 'run_healthcheck', 'list_all_users', 'search_users_by_name',
                          'get_user_details', 'list_active_users', 'list_locked_users',
                          'search_users_by_attribute', 'list_all_groups', 'ldap_search', 'run_monitor',
                          'get_replication_status', 'get_replication_topology', 'check_replication_lag',
                          'list_replication_conflicts', 'get_agreement_status', 'get_cache_statistics',
                          'get_connection_statistics', 'get_operation_statistics', 'get_thread_statistics',
                          'get_resource_utilization', 'get_performance_summary', 'get_capabilities',
                          'service_liveness', 'service_readiness'},
}
TOOL_CATEGORY = {tool: category for category, names in CATEGORIES.items() for tool in names}
KNOWN_TOOLS = frozenset(TOOL_CATEGORY) | {'other'}
SERVICE_TOOLS = {'server_health', 'service_liveness', 'service_readiness', 'list_healthcheck_errors',
                 'get_metrics_activity', 'record_metrics_feedback', 'render_case_packet'}
ALL_SERVERS = {'list_servers', 'first_look', 'get_replication_topology', 'get_capabilities',
               'collect_case_snapshot'}
GAP_FIELDS = {
    'first_look': ('evidence_gaps',),
    'run_healthcheck': ('checks_failed', 'discovery_errors'),
    'validate_configuration': ('checks_failed',),
    'get_replication_topology': ('servers_failed', 'agreement_errors'),
    **{t: ('probe_failures',) for t in ('get_cache_statistics', 'get_connection_statistics',
       'get_operation_statistics', 'get_thread_statistics', 'get_resource_utilization',
       'get_performance_summary')},
    **{t: ('unreadable_files', 'decompression_truncated', 'non_json_files')
       for t in CATEGORIES['logs']},
}


def tool_identity(name):
    # Never persist client-supplied unknown tool names. Extensions still get
    # activity/failure coverage; register their public names to break them out.
    return (name, TOOL_CATEGORY[name]) if name in TOOL_CATEGORY else ('other', 'other_diagnostics')


def operating_mode(server, name, arguments):
    active_readiness = name == 'service_readiness' and arguments.get('check_reachability')
    if name in SERVICE_TOOLS and not active_readiness:
        return 'service'
    targets = []
    for field in ('server_name', 'server1', 'server2'):
        value = arguments.get(field)
        if isinstance(value, str):
            targets.append(value)
    names = arguments.get('server_names')
    if isinstance(names, list):
        targets.extend(n for n in names if isinstance(n, str))
    if not targets and names != []:
        passive = name == 'list_servers' or (name == 'get_capabilities' and not arguments.get('check_reachability'))
        can_default = all(cfg.is_archive or cfg.is_offline for cfg in server.server_configs.values())
        if (name in ALL_SERVERS or active_readiness) and (passive or can_default):
            targets = list(server.server_configs)
        elif name in TOOL_CATEGORY and len(server.server_configs) == 1:
            targets = [server.default_server]
    modes = set()
    for target in targets:
        cfg = server.server_configs.get(target)
        if cfg is None:
            modes.add('unknown')
        else:
            modes.add('archive' if cfg.is_archive else 'offline' if cfg.is_offline else
                      'local_live' if cfg.is_local else 'remote_live')
    return next(iter(modes)) if len(modes) == 1 else 'mixed' if modes else 'unknown'


def result_outcome(name, result):
    data = getattr(result, 'structured_content', None)
    data = data if isinstance(data, dict) else {}
    code = data.get('error_code')
    code = code if isinstance(code, str) and code in ERROR_CODES else None
    failed = bool(getattr(result, 'is_error', False) or getattr(result, 'isError', False) or 'error' in data)
    evidence = data.get('evidence_status', 'unknown')
    if evidence not in ('complete', 'partial', 'unavailable'):
        evidence = 'unknown'
    if evidence != 'unavailable' and any(data.get(key) for key in GAP_FIELDS.get(name, ())):
        evidence = 'partial'
    if evidence != 'unavailable' and name == 'get_replication_topology' and isinstance(data.get('suffixes'), dict):
        if any(isinstance(v, dict) and v.get('analysis_status') in ('partial', 'unknown')
               for v in data['suffixes'].values()):
            evidence = 'partial'
    return ('timeout' if failed and code == 'LAMCP-TIMEOUT-001' else 'error' if failed else 'returned', evidence, code)


def exception_code(exc):
    # Middleware ToolErrors carry stable bracketed codes, not typed attributes.
    # Extract only exact registered markers; never persist exception text.
    message = str(exc)
    return next((code for code in sorted(ERROR_CODES) if f'[{code}]' in message), 'LAMCP-UNEXPECTED-001')
