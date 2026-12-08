"""389 Directory Server MCP server implementation."""

from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager, contextmanager
from typing import Any, AsyncIterator, Dict, Iterable, Iterator, List, Optional, Tuple

from fastmcp.exceptions import ResourceError, ToolError
from fastmcp.prompts import Message
from lib389.config import Config

from ldap_assistant_mcp.config.loader import load_config
from ldap_assistant_mcp.dirsrv_mcp.connection import (
    ConnectionManager,
    LiveServerRequired,
    UnknownServer,
    require_live_server,
)
from ldap_assistant_mcp.dirsrv_mcp.middleware import (
    LoggingMiddleware, ResponseSizeMiddleware, SourceAttributionMiddleware, TimeoutMiddleware,
)
from ldap_assistant_mcp.dirsrv_mcp.tools import (
    register_archive_tools,
    register_capability_tools,
    register_case_tools,
    register_config_tools,
    register_group_tools,
    register_health_tools,
    register_index_tools,
    register_log_tools,
    register_monitoring_tools,
    register_performance_tools,
    register_replication_tools,
    register_search_tools,
    register_server_tools,
    register_user_tools,
)
from ldap_assistant_mcp.dirsrv_mcp.tools.error_utils import format_error_message
from ldap_assistant_mcp.dirsrv_mcp.tools.logs import register_slow_search_tool
from ldap_assistant_mcp.core import (
    LDAPAssistantMCP,
    LDAPServerConfig,
    MCPSettings,
    configure_package_logging,
)
from ldap_assistant_mcp.lib.privacy import (
    PrivacySanitizer,
    config_attributes_for_output,
    config_values_for_output,
    is_secret_attribute,
)

__all__ = ["DirSrvMCP"]

_server_logger = logging.getLogger(__name__)

_DEFAULT_INSTRUCTIONS = """\
389 Directory Server health & diagnostics assistant (read-only).

Servers run in one of three modes — call `list_servers` first to see them:
- LIVE: running server reached over LDAP (all tools available)
- OFFLINE: stopped local instance (dse.ldif + logs; no LDAP connection)
- ARCHIVE: SOS report / support tarball (config + log analysis only)
Tools that need a live connection fail with a LiveServerRequired error on
offline/archive servers; pick the analyze_*/validate_*/compare_dse_* tools there.

Use archive aliases for historical questions. Select a live alias only when a
current-state observation is requested. Pass selected aliases to `first_look`, then
drill down with the specialized tools. `server_health` probes only this MCP
service, not the directory.

Privacy mode is ON by default: hostnames, DNs, and entry data are redacted or
count-only, and parse_* log tools, `ldap_search`, and `get_user_details` are
disabled. Statistics-focused analyze_* tools remain fully usable. Server names
(the `name` field from the configuration) are stable labels that are never
redacted — pass them unchanged between tool calls via `server_name`.

The `tool_navigator` prompt gives a complete tool map for a stated goal."""


@asynccontextmanager
async def _server_lifespan(server) -> AsyncIterator[dict]:
    """FastMCP lifespan: log startup, clean up temp dirs on shutdown."""
    _server_logger.info("server_starting")
    collector = getattr(server, '_metrics_collector', None)
    if collector is not None:
        collector.start()
    try:
        yield {}
    finally:
        if collector is not None:
            from anyio import CancelScope, to_thread
            # FastMCP 2 closes in-process transports inside a cancelled AnyIO
            # scope. Shield bounded flushing so the writer and file lock end
            # with the lifespan on both supported FastMCP major versions.
            with CancelScope(shield=True):
                await to_thread.run_sync(collector.close)
        from ldap_assistant_mcp.dirsrv_mcp.archive.loader import cleanup_temp_dirs

        cleanup_temp_dirs()
        _server_logger.info("server_stopped")


class DirSrvMCP(LDAPAssistantMCP):
    """FastMCP server exposing 389 Directory Server operations."""

    def __init__(
        self,
        *,
        config_path: Optional[str] = None,
        servers: Optional[Iterable[LDAPServerConfig]] = None,
        connection_manager: Optional[ConnectionManager] = None,
        settings: Optional[MCPSettings] = None,
        archive_only: bool = False,
        name: str = "389ds-mcp",
        instructions: Optional[str] = None,
        **kwargs: Any,
    ) -> None:
        # Configure stderr logging before anything can log (config-load
        # errors below must be visible); level refined once settings resolve.
        configure_package_logging()
        self.logger = logging.getLogger(
            f"ldap_assistant_mcp.{self.__class__.__name__}"
        )
        merged_servers, loaded_settings = self._collect_servers_and_settings(
            config_path=config_path, extra_servers=servers
        )

        # Use provided settings, loaded settings, or defaults
        # Note: We use _mcp_settings to avoid conflict with FastMCP's settings property
        self._mcp_settings = settings or loaded_settings or MCPSettings.from_env()
        if archive_only:
            if len(merged_servers) != 1 or not merged_servers[0].is_archive:
                raise ValueError("The archive profile requires exactly one archive in the inventory.")
            archive = merged_servers[0]
            if not archive.archive_path or archive.config_path or archive.logs_path:
                raise ValueError("Use archive_path and optional instance_name without separate config or log paths.")
            if (
                self._mcp_settings.expose_sensitive_data
                or self._mcp_settings.debug
                or self._mcp_settings.metrics_enabled
            ):
                raise ValueError("The archive profile requires sensitive-data exposure, debug and metrics to be off.")
            # The operator's inventory label may identify a customer.
            merged_servers = [archive.copy_with(name="archive")]
            instructions = "Use investigate_slow_searches with server_name='archive' and an inclusive incident window."
        from ldap_assistant_mcp.metrics.settings import metrics_settings
        metrics_settings({key: getattr(self._mcp_settings, key) for key in
                          ('metrics_enabled', 'metrics_file', 'metrics_max_bytes')})
        self._metrics_collector = None

        # Tools that scan all servers or parse large archives get extra time
        _max_t = self._mcp_settings.max_tool_timeout
        tool_timeouts = {
            "first_look": _max_t,
            "run_healthcheck": _max_t,
            "compare_dse_configs": _max_t,
            "analyze_archive": _max_t,
            "investigate_slow_searches": _max_t,
            "get_replication_topology": _max_t,
        }

        middleware = [
            LoggingMiddleware(),
            TimeoutMiddleware(
                default_timeout=self._mcp_settings.tool_timeout,
                max_timeout=self._mcp_settings.max_tool_timeout,
                tool_timeouts=tool_timeouts,
            ),
            ResponseSizeMiddleware(),
            SourceAttributionMiddleware(self),
        ]
        if self._mcp_settings.metrics_enabled:
            from ldap_assistant_mcp.metrics.collector import Collector
            from ldap_assistant_mcp.metrics.middleware import MetricsMiddleware
            self._metrics_collector = Collector(self, self._mcp_settings.metrics_file,
                                                self._mcp_settings.metrics_max_bytes)
            middleware.insert(0, MetricsMiddleware(self._metrics_collector))

        super().__init__(
            name=name,
            instructions=instructions or _DEFAULT_INSTRUCTIONS,
            servers=merged_servers or None,
            middleware=middleware,
            lifespan=_server_lifespan,
            **kwargs,
        )
        # Per-instance sanitizer: each DirSrvMCP instance gets its own
        # pseudonym scope (own random key), so tokens from one
        # investigation/server instance can never be correlated with
        # another's.  The process-global get_sanitizer() remains
        # for process-level consumers such as the stderr logging filter.
        self._sanitizer = PrivacySanitizer()

        self.connection_manager = connection_manager or ConnectionManager()
        for cfg in self.server_configs.values():
            self.connection_manager.add_server(cfg)

        # Wire debug mode (settings may come from the config file, not env,
        # so re-apply the package log level now that they are resolved)
        configure_package_logging(debug=self._mcp_settings.debug)
        if self._mcp_settings.debug:
            self.connection_manager.debug = True
            self.logger.setLevel(logging.DEBUG)

        self.logger.info(
            "DirSrv MCP initialized with %d server(s): %s (privacy_mode=%s, debug=%s)",
            len(self.server_configs),
            ", ".join(self.server_configs.keys()),
            not self._mcp_settings.expose_sensitive_data,
            self._mcp_settings.debug,
        )
        if self._mcp_settings.expose_sensitive_data:
            self.logger.warning(
                "Privacy mode is DISABLED (expose_sensitive_data=true): tool "
                "outputs will contain real DNs, hostnames, IP addresses, and "
                "configuration values. Use only with trusted/local LLMs — "
                "never with public LLMs against production directories."
            )

        if archive_only:
            register_slow_search_tool(self)
            return

        self._register_prompts()
        self._register_tools()
        if self._metrics_collector is not None:
            from ldap_assistant_mcp.metrics.tools import register_metrics_tools
            register_metrics_tools(self, self._metrics_collector)
        self._register_resources()

    @property
    def privacy_enabled(self) -> bool:
        """Return True if privacy mode is enabled (sensitive data is redacted)."""
        return not self._mcp_settings.expose_sensitive_data

    @property
    def debug_enabled(self) -> bool:
        """Return True if debug mode is enabled."""
        return self._mcp_settings.debug

    @property
    def sanitizer(self) -> PrivacySanitizer:
        """Return the privacy sanitizer instance."""
        return self._sanitizer

    def _collect_servers_and_settings(
        self,
        *,
        config_path: Optional[str],
        extra_servers: Optional[Iterable[LDAPServerConfig]],
    ) -> Tuple[List[LDAPServerConfig], Optional[MCPSettings]]:
        """Collect server configurations and settings from config file.

        Returns:
            Tuple of (server list, settings or None if not loaded from config)
        """
        merged: Dict[str, LDAPServerConfig] = {}
        loaded_settings: Optional[MCPSettings] = None

        explicit_config = config_path or os.environ.get("LDAP_SERVERS_CONFIG")
        if explicit_config:
            try:
                config = load_config(config_file=config_path)  # type: ignore[arg-type]
            except Exception as exc:
                # A config file was explicitly requested (config_path argument
                # or LDAP_SERVERS_CONFIG env var).  Swallowing the failure here
                # would silently discard every configured server and boot with
                # only the env-fallback default (invisible on stdio transport),
                # so fail loudly with the path and the underlying error.
                raise RuntimeError(
                    f"Failed to load LDAP server configuration from "
                    f"'{explicit_config}': {type(exc).__name__}: {exc}"
                ) from exc
            for server in config.servers:
                merged[server.name] = server
            loaded_settings = config.settings

        if extra_servers:
            for server in extra_servers:
                merged[server.name] = server

        return list(merged.values()), loaded_settings

    def _register_prompts(self) -> None:
        """Register guided troubleshooting prompts."""

        @self.prompt()
        def tool_navigator(goal: str) -> list[Message]:
            """Guide users through available tools and their usage."""

            return [
                Message(role="user", content=f"Directory task: {goal}"),
                Message(
                    role="assistant",
                    content=(
                        "Use the available MCP tools to accomplish the task. "
                        "Prefer specialized tools first, falling back to ldap_search for advanced queries.\n\n"
                        "**Server Modes:**\n"
                        "- LIVE = running server with LDAP connection\n"
                        "- OFFLINE = stopped local instance (dse.ldif + logs)\n"
                        "- ARCHIVE = SOS report or extracted tarball\n"
                        "Call `list_servers` to see which mode each server is in.\n\n"
                        "**Start Here — Health & Diagnostics:** [LIVE, OFFLINE, ARCHIVE]\n"
                        "- first_look: Health overview for selected server_names from list_servers.\n"
                        "- run_healthcheck: Deep lint checks (dseldif, config, backends, tls, etc.).\n"
                        "- list_healthchecks / list_healthcheck_errors: Discover available checks and error codes.\n"
                        "- server_health: Probe this MCP service only (config/mode flags) — NOT directory health.\n\n"
                        "**Performance (LIVE only):**\n"
                        "- get_performance_summary: Combined overview — use first for performance questions.\n"
                        "- get_cache_statistics: Entry/DN/DB cache hit ratios (drill into cache problems).\n"
                        "- get_connection_statistics: Connection counts, FD usage, CLOSE_WAIT.\n"
                        "- get_operation_statistics: Op counts by type, bind errors, data transfer.\n"
                        "- get_thread_statistics: Thread contention and max-threads hits.\n"
                        "- get_resource_utilization: Memory (RSS/swap), CPU, disk space.\n"
                        "- run_monitor: Raw cn=monitor attributes (use only when above tools lack a specific counter).\n\n"
                        "**Replication (LIVE only):**\n"
                        "- get_replication_status: Per-server replica config, RUV, and agreements.\n"
                        "- get_replication_topology: Cross-server topology map with role distribution.\n"
                        "- check_replication_lag: supplier update status per agreement. Consumer lag is unknown.\n"
                        "- list_replication_conflicts: Find conflict and glue entries needing resolution.\n"
                        "- get_agreement_status: Detailed single-agreement status with schedule and flow control.\n\n"
                        "**Configuration:** [LIVE, OFFLINE, ARCHIVE]\n"
                        "- get_server_configuration: View cn=config attributes (supports offline/archive).\n"
                        "- compare_server_configurations: Diff cn=config between two servers (any mode combination).\n"
                        "- get_backend_configuration: Backend settings and cache config.\n"
                        "- list_plugins: Plugin inventory with enabled/disabled status.\n"
                        "- list_indexes / analyze_index_configuration: Index review and best-practice audit.\n"
                        "- find_unindexed_searches: Parse access logs for notes=U/A patterns (local/archive).\n\n"
                        "**Log Analysis:** [LOCAL, ARCHIVE]\n"
                        "- analyze_access_log: Statistics only — operations, errors, slow queries (privacy-safe).\n"
                        "- analyze_error_log: Statistics only — severity distribution, components (privacy-safe).\n"
                        "- analyze_audit_log: Statistics only — change types and actors (privacy-safe).\n"
                        "- parse_access_log: Full entries (requires expose_sensitive_data=true).\n"
                        "- parse_error_log: Full entries (requires expose_sensitive_data=true).\n"
                        "- parse_audit_log: Full entries (requires expose_sensitive_data=true).\n\n"
                        "**Archive & Offline Analysis:** [OFFLINE, ARCHIVE only]\n"
                        "- analyze_archive: Inventory available data (config, logs, schema, SOS healthcheck).\n"
                        "- validate_configuration: Static config lint on dse.ldif.\n"
                        "- compare_dse_configs: Full entry-by-entry dse.ldif diff between two archives.\n\n"
                        "**User & Group Management (LIVE only):**\n"
                        "- list_all_users / list_active_users / list_locked_users\n"
                        "- search_users_by_name / search_users_by_attribute / get_user_details\n"
                        "- list_all_groups\n\n"
                        "**Advanced (LIVE only):**\n"
                        "- ldap_search(base_dn, scope, filter, attributes, attrs_only, limit)\n\n"
                        "State which tool you'll call next and why; keep outputs concise."
                    ),
                ),
            ]

        @self.prompt()
        def diagnose_replication() -> list[Message]:
            """Start a guided replication troubleshooting session."""

            return [
                Message(
                    role="user",
                    content="I need help diagnosing replication issues in my directory.",
                ),
                Message(
                    role="assistant",
                    content=(
                        "I'll help you diagnose replication issues. Let me perform a systematic analysis:\n\n"
                        "**Step 1: Check replication topology and agreement status**\n"
                        "I'll use `get_replication_status` to get an overview of all replicas and agreements.\n\n"
                        "**Step 2: Look for replication conflicts**\n"
                        "I'll use `list_replication_conflicts` to find any conflict or glue entries that need resolution.\n\n"
                        "**Step 3: Inspect supplier updates**\n"
                        "I'll use `check_replication_lag` to check supplier update errors. Consumer lag remains unknown.\n\n"
                        "**Step 4: Examine specific agreements if needed**\n"
                        "I'll use `get_agreement_status` to dive deeper into any problematic agreements.\n\n"
                        "Let me start by getting the replication status across your servers..."
                    ),
                ),
            ]

        @self.prompt()
        def performance_investigation() -> list[Message]:
            """Start a guided performance troubleshooting session."""

            return [
                Message(
                    role="user",
                    content="I need help investigating performance issues with my directory server.",
                ),
                Message(
                    role="assistant",
                    content=(
                        "I'll help investigate performance issues. Here's my systematic approach:\n\n"
                        "**Step 1: Get performance overview**\n"
                        "I'll use `get_performance_summary` for a quick view of key metrics and any obvious issues.\n\n"
                        "**Step 2: Check connection and operation load**\n"
                        "I'll use `get_connection_statistics` and `get_operation_statistics` to understand the workload.\n\n"
                        "**Step 3: Analyze cache efficiency**\n"
                        "I'll use `get_cache_statistics` to check if cache sizes are adequate - low hit ratios cause disk I/O.\n\n"
                        "**Step 4: Check thread utilization**\n"
                        "I'll use `get_thread_statistics` to identify thread pool contention.\n\n"
                        "**Step 5: Review resource usage**\n"
                        "I'll use `get_resource_utilization` to check memory, CPU, and disk space.\n\n"
                        "Let me start by getting a performance summary..."
                    ),
                ),
            ]

        @self.prompt()
        def daily_health_check() -> list[Message]:
            """Perform a comprehensive daily health check suitable for operations review."""

            return [
                Message(
                    role="user",
                    content="Please perform a daily health check of my directory infrastructure.",
                ),
                Message(
                    role="assistant",
                    content=(
                        "I'll perform a comprehensive daily health check covering all critical areas:\n\n"
                        "**1. Overall Health Assessment**\n"
                        "I'll select the relevant aliases from `list_servers` and use `first_look` to get a complete health overview including:\n"
                        "- Server connectivity\n"
                        "- Connection/thread utilization\n"
                        "- Replication status\n"
                        "- Cache efficiency\n"
                        "- Disk space\n"
                        "- Certificate expiration\n\n"
                        "**2. Detailed Health Checks**\n"
                        "I'll use `run_healthcheck` to run the full lint suite for configuration issues.\n\n"
                        "**3. Replication Verification** (if applicable)\n"
                        "I'll check supplier agreement status and look for conflicts.\n\n"
                        "**4. Performance Baseline**\n"
                        "I'll capture current performance metrics for trending.\n\n"
                        "Let me start with the comprehensive health overview..."
                    ),
                ),
            ]

        @self.prompt()
        def troubleshoot_connectivity() -> list[Message]:
            """Start a guided session to troubleshoot connection issues."""

            return [
                Message(
                    role="user",
                    content="I'm having trouble connecting to my directory server or clients are reporting connection issues.",
                ),
                Message(
                    role="assistant",
                    content=(
                        "I'll help troubleshoot connectivity issues. Let me check several areas:\n\n"
                        "**Step 1: Basic connectivity check**\n"
                        "I'll select the relevant aliases from `list_servers` and use `first_look` to verify server accessibility and basic health.\n\n"
                        "**Step 2: Connection capacity analysis**\n"
                        "I'll use `get_connection_statistics` to check:\n"
                        "- Current connection count vs. limits\n"
                        "- File descriptor utilization\n"
                        "- Connection states (CLOSE_WAIT can indicate client issues)\n\n"
                        "**Step 3: Thread availability**\n"
                        "I'll use `get_thread_statistics` to see if thread exhaustion is causing connection issues.\n\n"
                        "**Step 4: Resource constraints**\n"
                        "I'll use `get_resource_utilization` to check for resource exhaustion.\n\n"
                        "Let me start by checking basic connectivity..."
                    ),
                ),
            ]

        @self.prompt()
        def archive_investigation() -> list[Message]:
            """Start a guided SOS report or archive analysis session."""

            return [
                Message(
                    role="user",
                    content="I have an SOS report or archive from a 389 Directory Server and need help investigating it.",
                ),
                Message(
                    role="assistant",
                    content=(
                        "I'll help you investigate this archive systematically. Here's my approach:\n\n"
                        "**Step 1: Inventory available data**\n"
                        "I'll use `analyze_archive` to discover what data is available — config, logs, "
                        "schema, certificates, and any SOS healthcheck output.\n\n"
                        "**Step 2: Validate configuration**\n"
                        "I'll use `validate_configuration` to run static lint checks on dse.ldif — "
                        "security settings, password schemes, TLS versions, and more.\n\n"
                        "**Step 3: Check error logs**\n"
                        "I'll use `analyze_error_log` to look for error severity distribution, "
                        "component breakdown, and common patterns.\n\n"
                        "**Step 4: Analyze access patterns**\n"
                        "I'll use `analyze_access_log` to check for failed operations and unindexed searches. "
                        "For slow searches, I'll use `investigate_slow_searches` with the archive alias "
                        "and the reported start and end times, and include its source references.\n\n"
                        "**Step 5: Review recent changes**\n"
                        "If an audit log is available, I'll use `analyze_audit_log` to review change "
                        "type distribution and actor activity.\n\n"
                        "**Step 6: Compare against baseline**\n"
                        "If a known-good archive is available, I'll use `compare_dse_configs` to do a "
                        "full entry-by-entry comparison to identify what changed.\n\n"
                        "Let me start by inventorying the available data..."
                    ),
                ),
            ]

        @self.prompt()
        def intake_389ds_support_case(symptom: str) -> list[Message]:
            """Collect the minimum consequential facts for a new 389 DS support case, pick a route, then stop."""

            return [
                Message(role="user", content=f"New 389 DS support case: {symptom}"),
                Message(
                    role="assistant",
                    content=(
                        "I'll run a bounded case intake — collect the minimum facts that "
                        "change what we do next, select a route, and stop (no deep diagnosis yet).\n\n"
                        "**Step 1: What evidence do we have?**\n"
                        "I'll call `list_servers`, select the relevant aliases, and pass them to `collect_case_snapshot` to establish the "
                        "available modes (live/offline/archive) and evidence coverage — the "
                        "snapshot records every probe that failed, so we know what we CANNOT see.\n\n"
                        "**Step 2: Consequential intake facts**\n"
                        "Before collecting more, I need from you (only what's missing):\n"
                        "- Customer impact and scope (who/what is affected, how badly?)\n"
                        "- Onset time and timezone (when did it start?)\n"
                        "- Last known good state / recent changes (upgrade, config, network?)\n"
                        "- Any workaround currently in place?\n\n"
                        "**Step 3: Route selection**\n"
                        "Based on symptom + modes: replication issues -> `get_replication_status` "
                        "path; performance -> `get_performance_summary` path; log-driven incident "
                        "-> `build_389ds_incident_timeline` prompt; SOS archive -> `analyze_archive` "
                        "path.\n\n"
                        "**Output:** an intake record — impact, scope, onset, unknowns, available "
                        "modes, selected route, and next owner. I will state what the evidence "
                        "cannot establish rather than guessing.\n\n"
                        "Starting with the evidence inventory..."
                    ),
                ),
            ]

        @self.prompt()
        def build_389ds_incident_timeline(incident_window: str) -> list[Message]:
            """Build a cross-signal, time-bounded incident chronology; co-occurrence only, never causality."""

            return [
                Message(role="user", content=f"Build an incident timeline for: {incident_window}"),
                Message(
                    role="assistant",
                    content=(
                        "I'll build an evidence-linked incident chronology for that window.\n\n"
                        "**Step 1: Coverage first**\n"
                        "`inspect_log_coverage` — what logs exist and what time span they "
                        "actually cover. If the window falls outside the dataset, I'll say so "
                        "instead of returning an empty timeline.\n\n"
                        "**Step 2: Bucketed correlation**\n"
                        "`correlate_incident_window` with the incident window — error-log "
                        "severities, failed operations, and audit changes per time bucket, "
                        "with statistically anomalous buckets flagged as change points.\n\n"
                        "**Step 3: Drill into change points**\n"
                        "For each change point: `analyze_error_log` / `analyze_access_log` / "
                        "`analyze_audit_log` scoped to that bucket's time range to characterize "
                        "what changed (counts and patterns only in privacy mode).\n\n"
                        "**Step 4: Chronology**\n"
                        "A timeline of observations, each tied to its evidence: first anomaly, "
                        "correlated signals, config changes in the window, and coverage gaps. "
                        "Temporal co-occurrence is a lead, never proof of cause — I'll keep "
                        "observations separate from hypotheses.\n\n"
                        "Checking log coverage now..."
                    ),
                ),
            ]

        @self.prompt()
        def prepare_389ds_escalation(ask: str) -> list[Message]:
            """Assemble an engineering escalation packet from already-collected case evidence."""

            return [
                Message(role="user", content=f"Prepare an engineering escalation: {ask}"),
                Message(
                    role="assistant",
                    content=(
                        "I'll assemble an engineering-ready escalation packet from evidence "
                        "we already hold — rendering and validation only, no silent recollection.\n\n"
                        "**Required inputs** (tell me if any is missing):\n"
                        "- The case snapshot or evidence collected so far (or I'll run "
                        "`collect_case_snapshot` once, with your OK)\n"
                        "- What was already tried and ruled out\n"
                        "- The specific engineering ask and deadline\n\n"
                        "**Step 1: Validate evidence**\n"
                        "`render_case_packet(audience='engineering')` — every claim must resolve "
                        "to an evidence ID; unresolvable references fail instead of shipping.\n\n"
                        "**Step 2: Packet assembly**\n"
                        "Issue statement, impact, versions/topology (from the snapshot), timeline "
                        "(from `correlate_incident_window` if available), evidence index, "
                        "ruled-out paths, limitations (probes that failed and what that hides), "
                        "and the explicit ask.\n\n"
                        "**Step 3: Disclosure check**\n"
                        "In privacy mode the packet contains pseudonymized identifiers only; "
                        "I'll flag anything that still looks sensitive before you send it.\n\n"
                        "What evidence do we have so far, and what exactly is the engineering ask?"
                    ),
                ),
            ]

    def _register_resources(self) -> None:
        """Register MCP resources for cn=config access."""

        def _resource_error_detail(exc: BaseException) -> str:
            """Format an exception for ResourceError, scrubbing in privacy mode.

            Raw lib389 exception text can embed LDAP URIs, bind DNs, and
            hostnames, so it must pass through the sanitizer before being
            sent to the client (same policy as format_tool_error).
            """
            detail = format_error_message(exc)
            if self.privacy_enabled:
                detail = self._sanitizer.sanitize_text(detail)
            return detail

        def _require_live_default_server(uri: str) -> str:
            """Return the default server name, rejecting offline/archive modes.

            Resources read cn=config over a live LDAP connection, so they need
            the same live-mode guard the equivalent tools use.  The guard error
            is re-raised as ResourceError so mask_error_details does not hide
            the explanation from the client.
            """
            if len(self.server_configs) != 1:
                raise ResourceError("Select an alias from list_servers and read ldap://{server_name}/config.")
            target = self.select_server(None)
            try:
                self.require_live(target, f"{uri} resource")
            except LiveServerRequired as exc:
                raise ResourceError(str(exc)) from exc
            return target

        def _cn_config_json(target: str) -> str:
            """Return all cn=config attributes of *target* as a JSON string.

            Shared by the default-server ``config://config-all`` resource
            and the server-addressable ``ldap://{server_name}/config``
            template.  Sanitized in privacy mode.
            """
            import json as _json

            with self._connection(target) as (_, ds):
                try:
                    attrs = config_attributes_for_output(
                        Config(ds).get_all_attrs(), privacy_enabled=self.privacy_enabled,
                    )
                    # Preserve lib389's JSON entry shape and lowercase attribute keys.
                    return _json.dumps({
                        "type": "entry",
                        "dn": self._sanitizer.sanitize_dn("cn=config") if self.privacy_enabled else "cn=config",
                        "attrs": {name.lower(): values for name, values in attrs.items()},
                    }, indent=2)
                except Exception as exc:
                    self.logger.error("Error getting cn=config attributes: %s", exc)
                    raise ResourceError(
                        f"Failed to retrieve cn=config attributes: {_resource_error_detail(exc)}"
                    ) from exc

        @self.resource("config://config-all", mime_type="application/json")
        def get_cn_config_all_attributes() -> str:
            """Return all attributes for cn=config as JSON (default server).

            Credential fields are omitted. Privacy mode also masks all other values.
            """
            target = _require_live_default_server("config://config-all")
            return _cn_config_json(target)

        @self.resource("ldap://{server_name}/config", mime_type="application/json")
        def get_server_cn_config(server_name: str) -> str:
            """Return all cn=config attributes for the named server as JSON.

            Server-addressable variant of ``config://config-all`` for
            multi-server configurations: pass any configured server name
            (see the ``list_servers`` tool).  Requires a live server; in
            privacy mode all attribute values are masked. Credential fields are omitted.
            """
            if server_name not in self.server_configs:
                available = ", ".join(sorted(self.server_configs)) or "none"
                raise ResourceError(
                    f"Server '{server_name}' is not configured. "
                    f"Configured servers: {available}."
                )
            try:
                self.require_live(server_name, "ldap://{server_name}/config resource")
            except LiveServerRequired as exc:
                raise ResourceError(str(exc)) from exc
            return _cn_config_json(server_name)

        @self.resource(
            "config://config-attribute/{attribute}", mime_type="application/json"
        )
        def get_cn_config_attribute(attribute: str) -> Dict[str, Any]:
            """Return a specific attribute from cn=config.

            Credential fields are refused. Privacy mode masks all other values.
            """
            attr_name = attribute.strip()
            if is_secret_attribute(attr_name):
                # Credential attributes are never returned, in both privacy
                # and sensitive-data modes.
                raise ResourceError(
                    "Configuration reads require a named, non-credential attribute."
                )
            target = _require_live_default_server("config://config-attribute")
            with self._connection(target) as (_, ds):
                try:
                    config_entry = Config(ds)
                    values = config_values_for_output(
                        config_entry.get_attr_vals(attr_name), privacy_enabled=self.privacy_enabled,
                    )
                    return {
                        "type": "cn_config_attribute",
                        "attribute": attr_name,
                        "values": values,
                        "value": values[0] if values else None,
                    }
                except Exception as exc:
                    self.logger.error("Error getting cn=config attribute '%s': %s", attribute, exc)
                    raise ResourceError(
                        f"Failed to retrieve cn=config attribute '{attribute}': "
                        f"{_resource_error_detail(exc)}"
                    ) from exc

    def _register_tools(self) -> None:
        """Register all tools from modular tool files."""
        register_server_tools(self)
        register_health_tools(self)
        register_user_tools(self)
        register_group_tools(self)
        register_monitoring_tools(self)
        register_search_tools(self)
        register_replication_tools(self)
        register_performance_tools(self)
        register_index_tools(self)
        register_config_tools(self)
        register_log_tools(self)
        register_archive_tools(self)
        register_case_tools(self)
        register_capability_tools(self)

    def select_server(self, server_name: Optional[str]) -> str:
        """Resolve one diagnostic target before any connection is opened."""
        if server_name is None:
            if len(self.server_configs) != 1:
                raise ToolError("Select a server_name from list_servers.")
            return next(iter(self.server_configs))
        if server_name not in self.server_configs:
            raise UnknownServer(server_name, available=list(self.server_configs))
        return server_name

    def select_servers(self, names: Optional[List[str]], *, active: bool = True) -> List[str]:
        """Validate the entire scope before probing its first member."""
        if names is None:
            if active and len(self.server_configs) > 1 and any(
                not (s.is_archive or s.is_offline) for s in self.server_configs.values()
            ):
                raise ToolError("Select explicit server names from list_servers before contacting live LDAP.")
            return list(self.server_configs)
        if not names:
            raise ToolError("Select at least one server name from list_servers.")
        return list(dict.fromkeys(self.select_server(name) for name in names))

    @contextmanager
    def _connection(self, server_name: Optional[str] = None) -> Iterator[Tuple[str, Any]]:
        """Yield ``(server_name, ds)`` and close the connection on exit."""
        target = self.select_server(server_name)
        ds = self.connection_manager.connect(target)
        try:
            yield target, ds
        finally:
            try:
                ds.close()
            except Exception:
                pass

    def _get_base_dn(self, server_name: str) -> str:
        """Return the configured base DN for *server_name*, or raise."""
        config = self.get_server_config(server_name)
        if not config.base_dn:
            raise ToolError(f"Server '{server_name}' does not have a base DN configured")
        return config.base_dn

    def require_live(self, server_name: str, feature: str) -> None:
        """Guard that raises LiveServerRequired for offline/archive servers."""
        require_live_server(self.connection_manager, server_name, feature)

    def describe_servers(self) -> List[Dict[str, Any]]:
        """Describe available sources without exposing connection or filesystem details.

        Server names are never sanitized — they are user-chosen config
        labels and must remain stable so that LLM clients can pass them
        back to subsequent tool calls.  Do not put private information
        in server names.
        """
        rows = []
        for config in self.server_configs.values():
            row = {
                "name": config.name,
                "mode": "archive" if config.is_archive else "offline" if config.is_offline else "live",
                "is_local": config.is_local,
                "is_archive": config.is_archive,
                "is_offline": config.is_offline,
                "is_default": len(self.server_configs) == 1,
                "provider_type": config.provider_type,
                **config.investigation_metadata(),
            }
            rows.append(row)
        return rows
