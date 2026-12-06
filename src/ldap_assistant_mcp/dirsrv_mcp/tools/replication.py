"""Replication diagnostic tools for 389 Directory Server.

This module provides comprehensive replication monitoring and diagnostic capabilities
including status checks, topology mapping, lag analysis, and conflict detection.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, Dict, List, Optional
from urllib.parse import urlparse

import ldap

from lib389._constants import ReplicaRole
from lib389.conflicts import ConflictEntries, GlueEntries
from lib389.properties import AGMT_UPDATE_STATUS, AGMT_UPDATE_STATUS_JSON
from lib389.replica import Replicas, RUV

from mcp.types import ToolAnnotations

from ldap_assistant_mcp.dirsrv_mcp.connection import is_offline_or_archive
from ldap_assistant_mcp.dirsrv_mcp.tools.dse_utils import dn_equals
from ldap_assistant_mcp.dirsrv_mcp.tools.error_utils import format_error_message, format_tool_error
from ldap_assistant_mcp.lib.result_formatter import Severity, format_finding

if TYPE_CHECKING:
    from ldap_assistant_mcp.dirsrv_mcp.server import DirSrvMCP

_RO = ToolAnnotations(readOnlyHint=True, idempotentHint=True, destructiveHint=False, openWorldHint=True)

# lib389's Agreement.get_agmt_status() opens a NEW connection to the consumer
# and, when no explicit credentials are given, reuses the SUPPLIER's bind
# DN/password (lib389 agreement.py: get_consumer_maxcsn).  In heterogeneous
# topologies the consumer may not accept those credentials; that failure means
# the consumer-side status is UNKNOWN, not that replication is broken.
CONSUMER_STATUS_UNKNOWN_REASON = (
    "unknown - consumer connection could not be established with supplier credentials"
)

def _sanitize_replication_result(mcp: "DirSrvMCP", result: Dict[str, Any]) -> Dict[str, Any]:
    """Sanitize replication result for privacy mode."""
    if not mcp.privacy_enabled:
        return result

    sanitizer = mcp.sanitizer
    sanitized = dict(result)

    # Server names are never sanitized (user-chosen config labels).
    if "error" in sanitized and isinstance(sanitized["error"], str):
        sanitized["error"] = sanitizer.sanitize_text(sanitized["error"])

    if "replicas" in sanitized and isinstance(sanitized["replicas"], list):
        sanitized["replicas"] = [sanitizer.sanitize_replica(r) for r in sanitized["replicas"]]

    if "servers" in sanitized and isinstance(sanitized["servers"], list):
        sanitized["servers"] = [sanitizer.sanitize_server_info(s) for s in sanitized["servers"]]

    if "agreements" in sanitized and isinstance(sanitized["agreements"], list):
        sanitized["agreements"] = [sanitizer.sanitize_agreement(a) for a in sanitized["agreements"]]

    if "lag_data" in sanitized and isinstance(sanitized["lag_data"], list):
        sanitized["lag_data"] = [sanitizer.sanitize_agreement(a) for a in sanitized["lag_data"]]

    if "findings" in sanitized and isinstance(sanitized["findings"], list):
        sanitized["findings"] = sanitizer.sanitize_findings(sanitized["findings"])

    if "suffixes" in sanitized and isinstance(sanitized["suffixes"], dict):
        new_suffixes = {}
        for suffix, data in sanitized["suffixes"].items():
            anon_suffix = sanitizer.sanitize_suffix(suffix)
            new_data = {}
            for key, value in data.items():
                if key == "edges" and isinstance(value, list):
                    # Edge endpoints carry raw consumer host:port and
                    # agreement names; server config labels stay as-is.
                    new_data[key] = [
                        {
                            **e,
                            "target_host": sanitizer.sanitize_hostname(e.get("target_host")),
                            "target_port": "[port]",
                            "agreement": "[agreement]" if e.get("agreement") else e.get("agreement"),
                        }
                        if isinstance(e, dict)
                        else e
                        for e in value
                    ]
                else:
                    # Server-name lists and enum flags are never sanitized
                    new_data[key] = value
            new_suffixes[anon_suffix] = new_data
        sanitized["suffixes"] = new_suffixes

    if "agreement_errors" in sanitized and isinstance(sanitized["agreement_errors"], list):
        sanitized["agreement_errors"] = [
            {
                **e,
                "suffix": sanitizer.sanitize_suffix(e["suffix"]) if e.get("suffix") else e.get("suffix"),
                "error": sanitizer.sanitize_text(e.get("error", "")),
            }
            if isinstance(e, dict)
            else e
            for e in sanitized["agreement_errors"]
        ]

    if "suffix_filter" in sanitized and sanitized["suffix_filter"]:
        sanitized["suffix_filter"] = sanitizer.sanitize_suffix(sanitized["suffix_filter"])

    if "suffixes_checked" in sanitized and isinstance(sanitized["suffixes_checked"], list):
        sanitized["suffixes_checked"] = [
            sanitizer.sanitize_suffix(s) for s in sanitized["suffixes_checked"]
        ]

    if "search_errors" in sanitized and isinstance(sanitized["search_errors"], list):
        sanitized["search_errors"] = [
            {
                **e,
                "suffix": sanitizer.sanitize_suffix(e.get("suffix")),
                "error": sanitizer.sanitize_text(e.get("error", "")),
            }
            if isinstance(e, dict)
            else e
            for e in sanitized["search_errors"]
        ]

    if "discovery_errors" in sanitized and isinstance(sanitized["discovery_errors"], list):
        sanitized["discovery_errors"] = [
            {
                **e,
                "replica": sanitizer.sanitize_dn(e.get("replica")) if e.get("replica") else e.get("replica"),
                "error": sanitizer.sanitize_text(e.get("error", "")),
            }
            if isinstance(e, dict)
            else e
            for e in sanitized["discovery_errors"]
        ]

    # servers_checked / servers_failed: server names are never sanitized.

    if "conflicts" in sanitized and isinstance(sanitized["conflicts"], list):
        new_conflicts = []
        for c in sanitized["conflicts"]:
            nc = {
                **c,
                "dn": sanitizer.sanitize_dn(c.get("dn")),
                "suffix": sanitizer.sanitize_suffix(c.get("suffix")),
                "valid_entry_dn": sanitizer.sanitize_dn(c.get("valid_entry_dn")) if c.get("valid_entry_dn") else None,
                "conflict_attribute": sanitizer.sanitize_text(c.get("conflict_attribute", "")) if c.get("conflict_attribute") else None,
            }
            if isinstance(nc.get("error"), str):
                nc["error"] = sanitizer.sanitize_text(nc["error"])
            new_conflicts.append(nc)
        sanitized["conflicts"] = new_conflicts
    if "glue_entries" in sanitized and isinstance(sanitized["glue_entries"], list):
        new_glue = []
        for g in sanitized["glue_entries"]:
            ng = {
                **g,
                "dn": sanitizer.sanitize_dn(g.get("dn")),
                "suffix": sanitizer.sanitize_suffix(g.get("suffix")),
            }
            if isinstance(ng.get("error"), str):
                ng["error"] = sanitizer.sanitize_text(ng["error"])
            new_glue.append(ng)
        sanitized["glue_entries"] = new_glue

    if "filter" in sanitized and isinstance(sanitized["filter"], dict):
        new_filter = {}
        for key, value in sanitized["filter"].items():
            if key == "suffix" and value:
                new_filter[key] = sanitizer.sanitize_suffix(value)
            elif key == "agreement_name" and value:
                new_filter[key] = "[agreement]"
            else:
                new_filter[key] = value
        sanitized["filter"] = new_filter

    return sanitized

def _role_to_string(role: ReplicaRole) -> str:
    """Convert ReplicaRole enum to readable string."""
    role_map = {
        ReplicaRole.SUPPLIER: "supplier",
        ReplicaRole.HUB: "hub",
        ReplicaRole.CONSUMER: "consumer",
    }
    return role_map.get(role, "unknown")

def _parse_ruv_for_display(ruv: RUV) -> Dict[str, Any]:
    """Parse RUV object into displayable format with interpretation."""
    try:
        ruv_data = ruv.format_ruv()
        return {
            "data_generation": ruv_data.get("data_generation"),
            "replicas": ruv_data.get("ruvs", []),
            "replica_count": len(ruv_data.get("ruvs", [])),
        }
    except Exception as e:
        return {"error": format_error_message(e), "replicas": [], "replica_count": 0}

def _agreement_status(agmt, mcp: DirSrvMCP) -> Dict[str, Any]:
    # lib389 may reuse supplier credentials for a second bind to the consumer.
    if len(mcp.server_configs) > 1:
        raw = agmt.get_attr_val_utf8(AGMT_UPDATE_STATUS_JSON)
        try:
            update = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            update = None
        if isinstance(update, dict) and update.get("state") in ("green", "amber", "red"):
            return {
                "msg": "Unknown",
                "state": update["state"],
                "reason": update.get("message") or "No supplier update message.",
            }
        # The legacy "Error (N)" prefix also appears on successful updates
        # and busy replicas. Only an explicit LDAP error establishes failure.
        legacy = agmt.get_attr_val_utf8(AGMT_UPDATE_STATUS) or ""
        error = " - ldap error:" in legacy.lower()
        return {"msg": "Unknown", "state": "red" if error else "unknown",
                "reason": legacy or "Consumer status requires a separate LDAP target."}

    status = json.loads(agmt.get_agmt_status(return_json=True))
    # lib389 can swallow a consumer read error and return a normal status
    # containing a sentinel in place of either CSN.
    if any(not status.get(key) or status[key].lower() in ("unknown", "unavailable")
           for key in ("agmt_maxcsn", "con_maxcsn")):
        status["msg"] = "Unknown"
    return status


def _get_agreement_details(agmt, mcp: DirSrvMCP) -> Dict[str, Any]:
    """Extract detailed information from a replication agreement."""
    try:
        agmt_data = {
            "name": agmt.get_attr_val_utf8("cn"),
            "consumer_host": agmt.get_attr_val_utf8("nsDS5ReplicaHost"),
            "consumer_port": agmt.get_attr_val_utf8("nsDS5ReplicaPort"),
            "suffix": agmt.get_attr_val_utf8("nsDS5ReplicaRoot"),
            "transport": agmt.get_attr_val_utf8("nsDS5ReplicaTransportInfo"),
            "bind_method": agmt.get_attr_val_utf8("nsDS5ReplicaBindMethod"),
            "enabled": agmt.get_attr_val_utf8("nsds5ReplicaEnabled"),
        }

        try:
            agmt_data["status"] = _agreement_status(agmt, mcp)
        except ldap.INVALID_CREDENTIALS as e:
            agmt_data["status"] = {
                "state": "unknown",
                "msg": "Unknown",
                "reason": CONSUMER_STATUS_UNKNOWN_REASON,
                "error": format_error_message(e),
                "consumer_reachable": False,
            }
        except Exception as e:
            agmt_data["status"] = {"error": format_error_message(e), "state": "unknown"}

        agmt_data["last_update_start"] = agmt.get_attr_val_utf8("nsds5replicaLastUpdateStart")
        agmt_data["last_update_end"] = agmt.get_attr_val_utf8("nsds5replicaLastUpdateEnd")
        agmt_data["last_update_status"] = agmt.get_attr_val_utf8("nsds5replicaLastUpdateStatus")
        agmt_data["changes_sent"] = agmt.get_attr_val_utf8("nsds5replicaChangesSentSinceStartup")

        return agmt_data
    except Exception as e:
        mcp.logger.warning("Error getting agreement details: %s", e)
        return {"error": format_error_message(e)}

def _read_gaps(failures: set[str], observed: bool) -> Dict[str, Any]:
    """Describe missing evidence using fixed probe labels, never exception values."""
    if not failures:
        return {}
    return {"evidence_status": "partial" if observed else "unavailable",
            "failed_reads": sorted(failures)}


def register_replication_tools(mcp: DirSrvMCP) -> None:
    """Register replication diagnostic tools with the MCP server."""

    @mcp.tool(annotations=_RO, tags={"replication", "live"})
    def get_replication_status(server_name: Optional[str] = None) -> Dict[str, Any]:
        """Get replication configuration, RUV, and agreement status for one server. LIVE only.

        Start here when replication is broken or misbehaving on a specific server.
        For a cross-server topology map, use ``get_replication_topology``.
        For lag analysis, use ``check_replication_lag``.

        Args:
            server_name: Target server name. Required when multiple sources are configured.

        Returns:
            Per-suffix replica role, ID, RUV with CSN analysis, all
            agreements with status, and findings for detected issues.
        """
        target = mcp.select_server(server_name)
        if not target:
            return {
                "type": "replication_status",
                "error": "No server configured",
                "replicas": [],
            }
        mcp.require_live(target,"get_replication_status")

        ds = None
        try:
            ds = mcp.connection_manager.connect(target)
            replicas_obj = Replicas(ds)
            replicas_list = replicas_obj.list()

            if not replicas_list:
                return _sanitize_replication_result(mcp, {
                    "type": "replication_status",
                    "server": target,
                    "summary": "No replication configured",
                    "replicas": [],
                    "findings": [
                        format_finding(
                            title="No Replication Configured",
                            severity=Severity.INFO,
                            impact="This server is not participating in replication",
                            details="No replica entries found in cn=mapping tree,cn=config",
                            remediation="If replication is needed, configure it using dsconf or lib389",
                            server=target,
                        )
                    ],
                })

            findings: List[Dict[str, Any]] = []
            replicas_data = []
            failed_reads = set()

            for replica in replicas_list:
                try:
                    suffix = replica.get_suffix()
                    role = replica.get_role()
                    rid = replica.get_rid()
                    ruv = replica.get_ruv()

                    replica_info = {
                        "suffix": suffix,
                        "role": _role_to_string(role),
                        "replica_id": rid,
                        "ruv": _parse_ruv_for_display(ruv),
                        "agreements": [],
                    }

                    # Check for empty RUV (uninitialized replica)
                    if "error" in replica_info["ruv"]:
                        failed_reads.add("replica update vector")
                    elif not replica_info["ruv"]["replicas"]:
                        findings.append(
                            format_finding(
                                title=f"Uninitialized Replica: {suffix}",
                                severity=Severity.HIGH,
                                impact="Replica has no RUV - replication is not working",
                                details=f"The replica for suffix {suffix} has an empty RUV, indicating it has never been initialized",
                                remediation="Investigate why the replica is uninitialized. This could indicate a new replica that needs initialization, or a configuration issue. Consult documentation before performing replica initialization as it involves data transfer.",
                                server=target,
                                metadata={"suffix": suffix},
                            )
                        )

                    try:
                        agmts = replica.get_agreements()
                        for agmt in agmts.list():
                            agmt_details = _get_agreement_details(agmt, mcp)
                            replica_info["agreements"].append(agmt_details)
                            if "error" in agmt_details:
                                failed_reads.add("agreement details")

                            # Check agreement status
                            status = agmt_details.get("status", {})
                            if status.get("state") == "red":
                                findings.append(
                                    format_finding(
                                        title=f"Agreement Error: {agmt_details.get('name')}",
                                        severity=Severity.CRITICAL,
                                        impact=f"Replication to {agmt_details.get('consumer_host')}:{agmt_details.get('consumer_port')} is failing",
                                        details=status.get("reason", "Unknown error"),
                                        remediation="Check consumer connectivity, credentials, and server logs",
                                        server=target,
                                        metadata={"agreement": agmt_details.get("name"), "suffix": suffix},
                                    )
                                )
                            elif status.get("state") == "amber":
                                findings.append(
                                    format_finding(
                                        title=f"Agreement Warning: {agmt_details.get('name')}",
                                        severity=Severity.MEDIUM,
                                        impact=f"Replication to {agmt_details.get('consumer_host')} has warnings",
                                        details=status.get("reason", "Unknown warning"),
                                        remediation="Monitor the agreement and check server logs if issues persist",
                                        server=target,
                                        metadata={"agreement": agmt_details.get("name"), "suffix": suffix},
                                    )
                                )
                            elif status.get("msg") == "Not in Synchronization":
                                if "Replication still in progress" not in status.get("reason", ""):
                                    findings.append(
                                        format_finding(
                                            title=f"Replication Lag: {agmt_details.get('name')}",
                                            severity=Severity.MEDIUM,
                                            impact=f"Consumer {agmt_details.get('consumer_host')} is behind",
                                            details=f"Supplier CSN: {status.get('agmt_maxcsn')}, Consumer CSN: {status.get('con_maxcsn')}",
                                            remediation="Check for network issues or heavy load on supplier/consumer",
                                            server=target,
                                            metadata={"agreement": agmt_details.get("name"), "suffix": suffix},
                                        )
                                    )

                            if (agmt_details.get("enabled") or "on").lower() == "off":
                                findings.append(
                                    format_finding(
                                        title=f"Disabled Agreement: {agmt_details.get('name')}",
                                        severity=Severity.MEDIUM,
                                        impact=f"Replication to {agmt_details.get('consumer_host')} is disabled",
                                        details="The replication agreement is configured but disabled",
                                        remediation="Verify whether this agreement was intentionally disabled. If replication to this consumer is required, investigate why it was disabled before re-enabling.",
                                        server=target,
                                        metadata={"agreement": agmt_details.get("name"), "suffix": suffix},
                                    )
                                )

                    except Exception as e:
                        mcp.logger.warning("Error getting agreements for %s: %s", suffix, e)
                        failed_reads.add("agreement enumeration")
                        replica_info["agreements_error"] = format_error_message(e)

                    try:
                        tombstone_count = replica.get_tombstone_count()
                        replica_info["tombstone_count"] = tombstone_count
                        if tombstone_count > 10000:
                            findings.append(
                                format_finding(
                                    title=f"High Tombstone Count: {suffix}",
                                    severity=Severity.MEDIUM,
                                    impact="Large number of tombstones may affect performance",
                                    details=f"Found {tombstone_count} tombstones in {suffix}",
                                    remediation="Consider running tombstone purge or reviewing purge settings",
                                    server=target,
                                    metadata={"suffix": suffix, "count": tombstone_count},
                                )
                            )
                    except Exception:
                        failed_reads.add("tombstone count")

                    replicas_data.append(replica_info)

                except Exception as e:
                    mcp.logger.error("Error processing replica: %s", e)
                    failed_reads.add("replica details")
                    replicas_data.append({"error": format_error_message(e)})

            total_agreements = sum(len(r.get("agreements", [])) for r in replicas_data)
            error_count = sum(1 for f in findings if f.get("severity") in ["critical", "high"])

            consumer_unknown = any(
                agmt.get("status", {}).get("msg", "Unknown") == "Unknown"
                for replica in replicas_data for agmt in replica.get("agreements", [])
            )
            if error_count > 0:
                summary = f"ISSUES DETECTED: {error_count} critical/high issues found"
            elif failed_reads:
                summary = "UNKNOWN: replication evidence could not be read completely"
            elif consumer_unknown:
                summary = "UNKNOWN: consumer agreement status unavailable"
            elif findings:
                summary = f"WARNINGS: {len(findings)} issue(s) found across {len(replicas_data)} replica(s)"
            else:
                summary = f"HEALTHY: {len(replicas_data)} replica(s) with {total_agreements} agreement(s) operating normally"

            return _sanitize_replication_result(mcp, {
                "type": "replication_status",
                "server": target,
                "summary": summary,
                "replica_count": len(replicas_data),
                "total_agreements": total_agreements,
                **({"evidence_status": "partial"} if consumer_unknown else {}),
                **_read_gaps(failed_reads, any("suffix" in r for r in replicas_data)),
                "replicas": replicas_data,
                "findings": findings,
            })

        except Exception as e:
            mcp.logger.error("Error getting replication status: %s", e)
            err_msg = format_error_message(e)
            result = format_tool_error(e, mcp, "replication_status", server=target)
            result["summary"] = f"FAILED: {err_msg}"
            result["replicas"] = []
            result["findings"] = [
                format_finding(
                    title="Replication Status Check Failed",
                    severity=Severity.HIGH,
                    impact="Unable to retrieve replication information",
                    details=err_msg,
                    remediation="Check server connectivity and permissions",
                    server=target,
                )
            ]
            return _sanitize_replication_result(mcp, result)
        finally:
            if ds:
                try:
                    ds.close()
                except Exception:
                    pass

    @mcp.tool(annotations=_RO, tags={"replication", "live"})
    def get_replication_topology(server_names: Optional[List[str]] = None) -> Dict[str, Any]:
        """Map replication topology within the selected server_names. LIVE only.

        Queries each selected live server to build a cross-server view.
        Offline/archive servers are included as nodes but cannot report
        live agreement status. For single-server details, use
        ``get_replication_status`` instead.

        Returns:
            All servers with roles, inter-server agreements, topology
            graph, and findings (single points of failure, orphaned replicas).
        """
        server_names = mcp.select_servers(server_names)

        if not server_names:
            return {
                "type": "replication_topology",
                "error": "No servers configured",
                "servers": [],
            }

        topology = {
            "type": "replication_topology",
            "servers": [],
            "agreements": [],
            "findings": [],
            "suffixes": {},
        }

        servers_checked = []
        servers_failed = []
        # Agreement/replica collection failures: without this evidence the
        # edge-level topology analysis for the affected suffixes is UNKNOWN.
        agreement_errors: List[Dict[str, Any]] = []
        observed_topology = False

        for server_name in server_names:
            # Skip offline/archive servers - they can't provide live replication status
            if is_offline_or_archive(mcp.connection_manager, server_name):
                config = mcp.connection_manager.get_config(server_name)
                mode = "archive" if config.is_archive else "offline"
                servers_failed.append(server_name)
                topology["findings"].append(
                    format_finding(
                        title=f"Skipped {mode.title()} Server: {server_name}",
                        severity=Severity.INFO,
                        impact=f"{mode.title()} servers cannot provide live replication topology data",
                        details=f"Server '{server_name}' is in {mode} mode",
                        remediation="Use a live server for replication topology analysis",
                        server=server_name,
                    )
                )
                continue

            ds = None
            try:
                ds = mcp.connection_manager.connect(server_name)
                servers_checked.append(server_name)

                live_config = mcp.connection_manager.get_config(server_name)
                server_info = {
                    "name": server_name,
                    "url": live_config.ldap_url,
                    "replicas": [],
                }

                replicas_obj = Replicas(ds)
                replicas_list = replicas_obj.list()

                if not replicas_list:
                    observed_topology = True
                for replica in replicas_list:
                    suffix = None
                    try:
                        suffix = replica.get_suffix()
                        role = replica.get_role()
                        rid = replica.get_rid()

                        replica_data = {
                            "suffix": suffix,
                            "role": _role_to_string(role),
                            "replica_id": rid,
                        }
                        server_info["replicas"].append(replica_data)
                        observed_topology = True

                        # Track suffixes across topology
                        if suffix not in topology["suffixes"]:
                            topology["suffixes"][suffix] = {
                                "suppliers": [],
                                "hubs": [],
                                "consumers": [],
                            }

                        role_str = _role_to_string(role)
                        if role_str == "supplier":
                            topology["suffixes"][suffix]["suppliers"].append(server_name)
                        elif role_str == "hub":
                            topology["suffixes"][suffix]["hubs"].append(server_name)
                        elif role_str == "consumer":
                            topology["suffixes"][suffix]["consumers"].append(server_name)

                        try:
                            agmts = replica.get_agreements()
                            for agmt in agmts.list():
                                agreement_info = {
                                    "source": server_name,
                                    "target_host": agmt.get_attr_val_utf8("nsDS5ReplicaHost"),
                                    "target_port": agmt.get_attr_val_utf8("nsDS5ReplicaPort"),
                                    "suffix": suffix,
                                    "name": agmt.get_attr_val_utf8("cn"),
                                    "enabled": agmt.get_attr_val_utf8("nsds5ReplicaEnabled") or "on",
                                }
                                topology["agreements"].append(agreement_info)
                        except Exception as e:
                            mcp.logger.warning("Error getting agreements from %s: %s", server_name, e)
                            agreement_errors.append({
                                "server": server_name,
                                "suffix": suffix,
                                "error": format_error_message(e),
                            })

                    except Exception as e:
                        mcp.logger.warning("Error processing replica on %s: %s", server_name, e)
                        agreement_errors.append({
                            "server": server_name,
                            "suffix": suffix,
                            "probe": "replica details",
                            "error": format_error_message(e),
                        })

                topology["servers"].append(server_info)

            except Exception as e:
                servers_failed.append(server_name)
                topology["findings"].append(
                    format_finding(
                        title=f"Failed to Query Server: {server_name}",
                        severity=Severity.HIGH,
                        impact="Cannot include this server in topology analysis",
                        details=str(e),
                        remediation="Check server connectivity and credentials",
                        server=server_name,
                    )
                )
            finally:
                if ds:
                    try:
                        ds.close()
                    except Exception:
                        pass

        # Resolve agreement targets (host:port) to configured server names so
        # the analysis can reason about actual edges, not just role counts.
        endpoint_to_server: Dict[tuple, str] = {}
        live_configs = {
            name: cfg for name, cfg in mcp.server_configs.items()
            if not (cfg.is_archive or cfg.is_offline)
        }
        for name, cfg in live_configs.items():
            try:
                parsed = urlparse(cfg.ldap_url)
                host = (parsed.hostname or "").lower()
                port = parsed.port or (636 if parsed.scheme == "ldaps" else 389)
            except Exception:
                continue
            endpoint = (host, str(port))
            if host and (endpoint not in endpoint_to_server or name in server_names):
                endpoint_to_server[endpoint] = name

        subset = bool(live_configs.keys() - set(server_names))
        incomplete_live_scope = bool(live_configs.keys() - {s["name"] for s in topology["servers"]})
        for suffix, roles in topology["suffixes"].items():
            read_errors = [e for e in agreement_errors if e["suffix"] is None or dn_equals(e["suffix"], suffix)]
            roles_complete = not incomplete_live_scope and not any(
                e.get("probe") == "replica details" for e in read_errors
            )
            members: List[str] = []
            for role_key in ("suppliers", "hubs", "consumers"):
                for member in roles.get(role_key, []):
                    if member not in members:
                        members.append(member)

            # Directed edges for this suffix from the collected agreements
            edges: List[Dict[str, Any]] = []
            for agmt in topology["agreements"]:
                if (agmt.get("suffix") or "").lower() != suffix.lower():
                    continue
                target_key = (
                    (agmt.get("target_host") or "").lower(),
                    str(agmt.get("target_port") or ""),
                )
                edges.append({
                    "source": agmt.get("source"),
                    "target_host": agmt.get("target_host"),
                    "target_port": agmt.get("target_port"),
                    "target_server": endpoint_to_server.get(target_key),
                    "agreement": agmt.get("name"),
                    "enabled": agmt.get("enabled", "on"),
                })

            enabled_edges = [e for e in edges if (e.get("enabled") or "on").lower() != "off"]
            unresolved = [e for e in enabled_edges if e["target_server"] is None]
            outgoing = {m: [e for e in enabled_edges if e["source"] == m] for m in members}
            incoming = {m: [e for e in enabled_edges if e["target_server"] == m] for m in members}

            if read_errors:
                analysis_status = "unknown"
            elif unresolved or incomplete_live_scope:
                # An unobserved peer may supply an inbound agreement.
                analysis_status = "partial"
            else:
                analysis_status = "complete"

            roles["edges"] = edges
            roles["servers_without_outgoing_agreements"] = [
                m for m in members if m not in roles.get("consumers", []) and not outgoing[m]
            ]
            roles["servers_without_incoming_agreements"] = [
                m for m in members if not incoming[m]
            ]
            roles["analysis_status"] = analysis_status

            # Check for single supplier (no redundancy)
            if roles_complete and len(roles["suppliers"]) == 1 and (roles["hubs"] or roles["consumers"]):
                topology["findings"].append(
                    format_finding(
                        title=f"Single Supplier for {suffix}",
                        severity=Severity.MEDIUM,
                        impact="No supplier redundancy - single point of failure for writes",
                        details=f"Only {roles['suppliers'][0]} is a supplier for {suffix}",
                        remediation="Consider adding another supplier for high availability",
                        metadata={"suffix": suffix, "supplier": roles["suppliers"][0]},
                    )
                )

            # Check for consumers with no suppliers
            if roles_complete and roles["consumers"] and not roles["suppliers"]:
                topology["findings"].append(
                    format_finding(
                        title=f"Orphaned Consumers for {suffix}",
                        severity=Severity.HIGH,
                        impact="Consumer replicas exist but no suppliers are configured",
                        details=f"Consumers {roles['consumers']} have no supplier for {suffix}",
                        remediation="Investigate the replication topology configuration. Consumers exist without corresponding suppliers in the configured servers, which may indicate misconfiguration or incomplete topology setup.",
                        metadata={"suffix": suffix, "consumers": roles["consumers"]},
                    )
                )

            if analysis_status == "unknown":
                affected = sorted({e["server"] for e in read_errors})
                roles["failed_servers"] = affected
                topology["findings"].append(
                    format_finding(
                        title=f"Topology Analysis Incomplete for {suffix}",
                        severity=Severity.MEDIUM,
                        impact="Agreement data could not be collected from every member - connectivity conclusions for this suffix are unknown",
                        details=f"Agreement collection failed on: {', '.join(affected)}",
                        remediation="Check the recorded agreement_errors, fix access to the affected servers, and re-run the topology analysis",
                        metadata={"suffix": suffix, "servers": affected},
                    ) | {"evidence_ref": None}
                )
            elif analysis_status == "partial" and unresolved:
                topology["findings"].append(
                    format_finding(
                        title=f"Unresolved Agreement Targets for {suffix}",
                        severity=Severity.INFO,
                        impact="Some agreements target hosts that match no configured server - inbound connectivity cannot be fully verified",
                        details=f"{len(unresolved)} agreement(s) for {suffix} target hosts outside the configured server list",
                        remediation="Add the missing servers to the MCP configuration to complete the topology analysis",
                        metadata={"suffix": suffix, "unresolved_count": len(unresolved)},
                    )
                )
            elif analysis_status == "complete":
                # Edge-based connectivity findings (only when agreement
                # evidence is complete enough to support the claim).
                if len(members) > 1:
                    for member in members:
                        if outgoing[member] or incoming[member]:
                            continue
                        topology["findings"].append(
                            format_finding(
                                title=f"Isolated Replica: {member} for {suffix}",
                                severity=Severity.HIGH,
                                impact="This replica has no enabled replication agreements to or from any configured server - it does not exchange data",
                                details=f"Server {member} holds a replica of {suffix} but no enabled agreement connects it to the rest of the topology",
                                remediation="Create (or re-enable) replication agreements connecting this server, or remove the stale replica configuration",
                                metadata={"suffix": suffix, "server": member},
                            )
                        )

                if len(roles["suppliers"]) >= 2:
                    supplier_set = set(roles["suppliers"])
                    for supplier in roles["suppliers"]:
                        inbound_from_suppliers = [
                            e for e in incoming[supplier]
                            if e["source"] in supplier_set and e["source"] != supplier
                        ]
                        if not inbound_from_suppliers:
                            topology["findings"].append(
                                format_finding(
                                    title=f"Supplier Without Inbound Supplier Agreement: {supplier} for {suffix}",
                                    severity=Severity.MEDIUM,
                                    impact="Multiple suppliers exist but this one receives no updates from any other supplier - write redundancy is illusory and data can diverge",
                                    details=f"No enabled agreement from another supplier targets {supplier} for {suffix}",
                                    remediation="Add replication agreements between suppliers so every supplier receives updates from at least one peer",
                                    metadata={"suffix": suffix, "supplier": supplier},
                                )
                            )

        for err in agreement_errors:
            topology["findings"].append(
                format_finding(
                    title=f"Incomplete Agreement Data: {err['server']}",
                    severity=Severity.MEDIUM,
                    impact="Replication agreements could not be enumerated - the topology map is incomplete",
                    details=err["error"] if err.get("suffix") is None
                    else f"Agreement enumeration failed for suffix {err['suffix']}: {err['error']}",
                    remediation="Check server connectivity and permissions, then re-run the topology analysis",
                    server=err["server"],
                    metadata={"suffix": err.get("suffix")},
                ) | {"evidence_ref": None}
            )

        total_replicas = sum(len(s.get("replicas", [])) for s in topology["servers"])
        if topology["findings"]:
            summary = f"ISSUES DETECTED: Topology has {len(topology['findings'])} potential issues"
        elif incomplete_live_scope:
            summary = "PARTIAL: the selected servers do not cover the full live topology"
        else:
            summary = f"HEALTHY: {len(servers_checked)} servers, {total_replicas} replicas, {len(topology['agreements'])} agreements"

        topology["summary"] = "Selected servers only: " + summary if subset else summary
        if incomplete_live_scope or agreement_errors or not observed_topology:
            topology["evidence_status"] = "partial" if observed_topology else "unavailable"
        topology["selected_servers"] = server_names
        topology["servers_checked"] = servers_checked
        topology["servers_failed"] = servers_failed
        topology["agreement_errors"] = agreement_errors

        return _sanitize_replication_result(mcp, topology)

    @mcp.tool(annotations=_RO, tags={"replication", "live"})
    def check_replication_lag(
        suffix: Optional[str] = None,
        server_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Measure replication lag by comparing supplier and consumer CSNs. LIVE only.

        Use this when ``first_look`` or ``get_replication_status`` indicates
        stale agreements. Returns per-agreement lag severity and timestamps.

        In a multi-source inventory, consumer CSNs are unknown. With a single
        configured source, reading the consumer CSN opens a connection to each consumer
        using this server's (the supplier's) bind credentials. If a consumer
        does not accept them, its status is reported as unknown.

        Args:
            suffix: Specific suffix to check. If not specified, checks all.
            server_name: Target server name. Required when multiple sources are configured.

        Returns:
            Per-agreement lag status (in_sync, syncing, lagging, error,
            unknown) with CSN comparisons, severity assessment, and
            recommendations. Agreements still catching up are counted
            separately from synchronized ones.
        """
        target = mcp.select_server(server_name)
        if not target:
            return {
                "type": "replication_lag",
                "error": "No server configured",
            }
        mcp.require_live(target,"check_replication_lag")

        ds = None
        try:
            ds = mcp.connection_manager.connect(target)
            replicas_obj = Replicas(ds)
            replicas_list = replicas_obj.list()

            if not replicas_list:
                return _sanitize_replication_result(mcp, {
                    "type": "replication_lag",
                    "server": target,
                    "summary": "No replication configured",
                    "lag_data": [],
                })

            lag_data = []
            failed_reads = set()
            completed_replicas = 0
            findings = []
            in_sync_count = 0
            lagging_count = 0
            error_count = 0
            catching_up_count = 0
            unknown_count = 0

            for replica in replicas_list:
                try:
                    rep_suffix = replica.get_suffix()
                    if suffix and rep_suffix.lower() != suffix.lower():
                        continue

                    role = replica.get_role()
                    if role == ReplicaRole.CONSUMER:
                        # Consumers don't have outbound agreements
                        continue

                    agmts = replica.get_agreements()
                    for agmt in agmts.list():
                        agmt_name = agmt.get_attr_val_utf8("cn")
                        consumer_host = agmt.get_attr_val_utf8("nsDS5ReplicaHost")
                        consumer_port = agmt.get_attr_val_utf8("nsDS5ReplicaPort")

                        lag_entry = {
                            "suffix": rep_suffix,
                            "agreement": agmt_name,
                            "consumer": f"{consumer_host}:{consumer_port}",
                        }

                        try:
                            status = _agreement_status(agmt, mcp)

                            lag_entry["status"] = status.get("msg", "Unknown")
                            lag_entry["supplier_csn"] = status.get("agmt_maxcsn", "Unknown")
                            lag_entry["consumer_csn"] = status.get("con_maxcsn", "Unknown")
                            lag_entry["state"] = status.get("state", "unknown")
                            lag_entry["reason"] = status.get("reason", "")

                            if status.get("state") == "red":
                                lag_entry["lag_status"] = "error"
                                error_count += 1
                                findings.append(
                                    format_finding(
                                        title=f"Replication Error: {agmt_name}",
                                        severity=Severity.CRITICAL,
                                        impact=f"Replication to {consumer_host} is failing",
                                        details=status.get("reason", "Unknown error"),
                                        remediation="Check consumer connectivity and server logs",
                                        server=target,
                                        metadata={"agreement": agmt_name, "suffix": rep_suffix},
                                    )
                                )
                            elif lag_entry["status"] == "Unknown" or lag_entry["state"] == "unknown":
                                lag_entry["lag_status"] = "unknown"
                                unknown_count += 1
                            elif lag_entry["status"] == "In Synchronization":
                                lag_entry["lag_status"] = "in_sync"
                                in_sync_count += 1
                            elif "Replication still in progress" in lag_entry["reason"]:
                                lag_entry["lag_status"] = "syncing"
                                catching_up_count += 1
                            else:
                                lag_entry["lag_status"] = "lagging"
                                lagging_count += 1
                                findings.append(
                                    format_finding(
                                        title=f"Replication Lag Detected: {agmt_name}",
                                        severity=Severity.MEDIUM,
                                        impact=f"Consumer {consumer_host} is behind supplier",
                                        details=f"Supplier CSN: {lag_entry['supplier_csn']}, Consumer CSN: {lag_entry['consumer_csn']}",
                                        remediation="Check network connectivity, consumer load, and changelog",
                                        server=target,
                                        metadata={"agreement": agmt_name, "suffix": rep_suffix},
                                    )
                                )

                        except ldap.INVALID_CREDENTIALS as e:
                            # The consumer rejected the supplier's credentials
                            # (lib389 reuses them for the consumer connection).
                            # Consumer status is unknown - this is not, by
                            # itself, a replication error.
                            lag_entry["status"] = "unknown"
                            lag_entry["lag_status"] = "unknown"
                            lag_entry["reason"] = CONSUMER_STATUS_UNKNOWN_REASON
                            lag_entry["error"] = format_error_message(e)
                            unknown_count += 1
                        except Exception as e:
                            lag_entry["status"] = "unknown"
                            lag_entry["error"] = format_error_message(e)
                            lag_entry["lag_status"] = "unknown"
                            failed_reads.add("consumer agreement status")
                            unknown_count += 1

                        lag_data.append(lag_entry)
                    completed_replicas += 1

                except Exception as e:
                    failed_reads.add("replica agreements")
                    mcp.logger.warning("Error checking lag for replica: %s", e)

            total = in_sync_count + catching_up_count + lagging_count + error_count + unknown_count
            if error_count > 0:
                summary = f"CRITICAL: {error_count} agreement(s) in error state"
            elif lagging_count > 0:
                summary = f"WARNING: {lagging_count} of {total} agreement(s) showing lag"
            elif failed_reads:
                summary = "UNKNOWN: replication lag evidence could not be read completely"
            elif unknown_count > 0:
                reason = "outside selected scope" if len(mcp.server_configs) > 1 else "could not compare CSNs using supplier credentials"
                summary = f"UNKNOWN: {unknown_count} of {total} agreement(s) have unknown consumer status ({reason})"
            elif catching_up_count > 0:
                summary = (
                    f"IN PROGRESS: {in_sync_count} synchronized, "
                    f"{catching_up_count} catching up"
                )
            elif total > 0:
                summary = f"HEALTHY: All {in_sync_count} agreement(s) in sync"
            else:
                summary = "No outbound replication agreements found"

            missing_csns = any(entry["status"] == "Unknown" for entry in lag_data)
            return _sanitize_replication_result(mcp, {
                "type": "replication_lag",
                "server": target,
                "suffix_filter": suffix,
                "summary": summary,
                "in_sync_count": in_sync_count,
                "catching_up_count": catching_up_count,
                "lagging_count": lagging_count,
                "error_count": error_count,
                "unknown_count": unknown_count,
                **({"evidence_status": "partial"} if unknown_count or missing_csns else {}),
                **_read_gaps(failed_reads, bool(lag_data or completed_replicas)),
                "lag_data": lag_data,
                "findings": findings,
            })

        except Exception as e:
            mcp.logger.error("Error checking replication lag: %s", e)
            result = format_tool_error(e, mcp, "replication_lag", server=target)
            result["lag_data"] = []
            return _sanitize_replication_result(mcp, result)
        finally:
            if ds:
                try:
                    ds.close()
                except Exception:
                    pass

    @mcp.tool(annotations=_RO, tags={"replication", "live"})
    def list_replication_conflicts(
        base_dn: Optional[str] = None,
        server_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Find replication conflict and glue entries that need resolution. LIVE only.

        Searches for nsds5ReplConflict attributes and glue objectclasses
        that arise from concurrent updates on multiple suppliers.

        Args:
            base_dn: Base DN to search. If not specified, searches all
                     replicated suffixes.
            server_name: Target server name. Required when multiple sources are configured.

        Returns:
            Conflict entries with details, glue entries, counts, and
            resolution recommendations.
        """
        target = mcp.select_server(server_name)
        if not target:
            return {
                "type": "replication_conflicts",
                "error": "No server configured",
            }
        mcp.require_live(target,"list_replication_conflicts")

        ds = None
        try:
            ds = mcp.connection_manager.connect(target)

            # Determine which suffixes to check. Discovery failures are
            # preserved: a suffix that vanished from discovery must not
            # silently vanish from the conflict conclusion.
            suffixes_to_check = []
            discovery_errors: List[Dict[str, str]] = []
            if base_dn:
                suffixes_to_check.append(base_dn)
            else:
                # Get all replicated suffixes
                replicas_obj = Replicas(ds)
                for replica in replicas_obj.list():
                    try:
                        suffixes_to_check.append(replica.get_suffix())
                    except Exception as e:
                        mcp.logger.warning("Error reading replica suffix: %s", e)
                        discovery_errors.append({
                            "replica": str(getattr(replica, "dn", "unknown")),
                            "error": format_error_message(e),
                        })

            if not suffixes_to_check:
                if discovery_errors:
                    return _sanitize_replication_result(mcp, {
                        "type": "replication_conflicts",
                        "server": target,
                        "summary": (
                            f"INCOMPLETE: suffix discovery failed for "
                            f"{len(discovery_errors)} replica(s) - conflict status unknown"
                        ),
                        "evidence_status": "partial",
                        "discovery_errors": discovery_errors,
                        "conflicts": [],
                        "glue_entries": [],
                    })
                return _sanitize_replication_result(mcp, {
                    "type": "replication_conflicts",
                    "server": target,
                    "summary": "No replicated suffixes found",
                    "evidence_status": "complete",
                    "conflicts": [],
                    "glue_entries": [],
                })

            all_conflicts = []
            all_glue = []
            findings = []
            search_errors: List[Dict[str, str]] = []

            for suffix in suffixes_to_check:
                # Find conflict entries
                try:
                    conflicts = ConflictEntries(ds, suffix)
                    for conflict in conflicts.list():
                        try:
                            conflict_data = {
                                "dn": conflict.dn,
                                "suffix": suffix,
                                "conflict_attribute": conflict.get_attr_val_utf8("nsds5ReplConflict"),
                                "objectclasses": conflict.get_attr_vals_utf8("objectClass"),
                            }

                            # Try to get the valid entry it conflicts with
                            try:
                                valid_entry = conflict.get_valid_entry()
                                conflict_data["valid_entry_dn"] = valid_entry.dn
                            except Exception:
                                conflict_data["valid_entry_dn"] = "Unable to determine"

                            all_conflicts.append(conflict_data)
                        except Exception as e:
                            all_conflicts.append({"dn": str(conflict.dn), "error": str(e)})

                except Exception as e:
                    mcp.logger.warning("Error searching conflicts in %s: %s", suffix, e)
                    search_errors.append({
                        "suffix": suffix,
                        "search": "conflicts",
                        "error": format_error_message(e),
                    })

                # Find glue entries
                try:
                    glue_entries = GlueEntries(ds, suffix)
                    for glue in glue_entries.list():
                        try:
                            glue_data = {
                                "dn": glue.dn,
                                "suffix": suffix,
                                "objectclasses": glue.get_attr_vals_utf8("objectClass"),
                            }
                            all_glue.append(glue_data)
                        except Exception as e:
                            all_glue.append({"dn": str(glue.dn), "error": str(e)})

                except Exception as e:
                    mcp.logger.warning("Error searching glue entries in %s: %s", suffix, e)
                    search_errors.append({
                        "suffix": suffix,
                        "search": "glue",
                        "error": format_error_message(e),
                    })

            # Generate findings
            total_issues = len(all_conflicts) + len(all_glue)
            if all_conflicts:
                # Generate dsconf command examples for the first conflict
                first_conflict_dn = all_conflicts[0].get("dn", "<conflict_dn>") if all_conflicts else "<conflict_dn>"
                first_suffix = all_conflicts[0].get("suffix", suffixes_to_check[0]) if all_conflicts else suffixes_to_check[0]

                remediation_text = (
                    f"Review each conflict before resolution. Use dsconf repl-conflict commands:\n"
                    f"  1. Compare conflict with valid entry:\n"
                    f"     dsconf <instance> repl-conflict compare \"{first_conflict_dn}\"\n"
                    f"  2. Resolution options (choose based on comparison):\n"
                    f"     - Delete conflict (keep valid): dsconf <instance> repl-conflict delete \"<dn>\"\n"
                    f"     - Swap (replace valid with conflict): dsconf <instance> repl-conflict swap \"<dn>\"\n"
                    f"     - Convert (rename conflict): dsconf <instance> repl-conflict convert \"<dn>\" --new-rdn=cn=newname\n"
                    f"  3. List all conflicts: dsconf <instance> repl-conflict list {first_suffix}"
                )

                findings.append(
                    format_finding(
                        title=f"Replication Conflicts Found: {len(all_conflicts)}",
                        severity=Severity.HIGH,
                        impact="Conflict entries indicate replication issues that may cause data inconsistency",
                        details=f"Found {len(all_conflicts)} conflict entries across {len(suffixes_to_check)} suffix(es)",
                        remediation=remediation_text,
                        server=target,
                        metadata={"count": len(all_conflicts)},
                    )
                )

            if all_glue:
                first_glue_dn = all_glue[0].get("dn", "<glue_dn>") if all_glue else "<glue_dn>"

                glue_remediation = (
                    f"Glue entries are placeholders that may indicate orphaned entries. Review each glue entry:\n"
                    f"  - To delete if orphaned: ldapdelete -D \"cn=Directory Manager\" -W \"{first_glue_dn}\"\n"
                    f"  - To convert to real entry: Remove 'glue' objectclass and add appropriate attributes"
                )

                findings.append(
                    format_finding(
                        title=f"Glue Entries Found: {len(all_glue)}",
                        severity=Severity.MEDIUM,
                        impact="Glue entries are placeholders created during replication that may need attention",
                        details=f"Found {len(all_glue)} glue entries across {len(suffixes_to_check)} suffix(es)",
                        remediation=glue_remediation,
                        server=target,
                        metadata={"count": len(all_glue)},
                    )
                )

            # A "no conflicts" all-clear requires every conflict AND glue
            # search to have completed on every discovered suffix.
            incomplete = bool(search_errors or discovery_errors)
            if incomplete:
                incomplete_suffixes = sorted({e["suffix"] for e in search_errors})
                parts = []
                if search_errors:
                    parts.append(
                        f"{len(search_errors)} search(es) failed in "
                        f"{len(incomplete_suffixes)} suffix(es)"
                    )
                if discovery_errors:
                    parts.append(f"suffix discovery failed for {len(discovery_errors)} replica(s)")
                summary = "INCOMPLETE: " + ", ".join(parts) + " - conflict status unknown"
                if total_issues:
                    summary += (
                        f"; {len(all_conflicts)} conflicts and {len(all_glue)} "
                        "glue entries found in completed searches"
                    )
            elif total_issues == 0:
                summary = f"HEALTHY: No conflicts found in {len(suffixes_to_check)} suffix(es)"
            else:
                summary = f"ISSUES FOUND: {len(all_conflicts)} conflicts, {len(all_glue)} glue entries"

            return _sanitize_replication_result(mcp, {
                "type": "replication_conflicts",
                "server": target,
                "summary": summary,
                "suffixes_checked": suffixes_to_check,
                "conflict_count": len(all_conflicts),
                "glue_count": len(all_glue),
                "evidence_status": "partial" if incomplete else "complete",
                "search_errors": search_errors,
                "discovery_errors": discovery_errors,
                "conflicts": all_conflicts,
                "glue_entries": all_glue,
                "findings": findings,
            })

        except Exception as e:
            mcp.logger.error("Error searching for conflicts: %s", e)
            result = format_tool_error(e, mcp, "replication_conflicts", server=target)
            result["conflicts"] = []
            result["glue_entries"] = []
            return _sanitize_replication_result(mcp, result)
        finally:
            if ds:
                try:
                    ds.close()
                except Exception:
                    pass

    @mcp.tool(annotations=_RO, tags={"replication", "live"})
    def get_agreement_status(
        agreement_name: Optional[str] = None,
        suffix: Optional[str] = None,
        server_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Get detailed status for one or all replication agreements. LIVE only.

        Use this to inspect schedule, flow control, and error details for
        a specific agreement. For a broader view, use ``get_replication_status``.
        Consumer-side sync status requires each consumer to accept this
        server's bind credentials; otherwise it is reported as unknown.

        Args:
            agreement_name: Specific agreement name. If not specified,
                           returns all agreements.
            suffix: Filter agreements by suffix.
            server_name: Target server name. Required when multiple sources are configured.

        Returns:
            Per-agreement configuration, sync status, last update
            timestamps, and error conditions.
        """
        target = mcp.select_server(server_name)
        if not target:
            return {
                "type": "agreement_status",
                "error": "No server configured",
            }
        mcp.require_live(target,"get_agreement_status")

        ds = None
        try:
            ds = mcp.connection_manager.connect(target)
            replicas_obj = Replicas(ds)
            replicas_list = replicas_obj.list()

            if not replicas_list:
                return _sanitize_replication_result(mcp, {
                    "type": "agreement_status",
                    "server": target,
                    "summary": "No replication configured",
                    "agreements": [],
                })

            agreements_data = []
            failed_reads = set()
            completed_replicas = 0
            findings = []

            for replica in replicas_list:
                try:
                    rep_suffix = replica.get_suffix()

                    # Filter by suffix if specified
                    if suffix and rep_suffix.lower() != suffix.lower():
                        continue

                    agmts = replica.get_agreements()
                    for agmt in agmts.list():
                        try:
                            agmt_name = agmt.get_attr_val_utf8("cn")

                            # Filter by agreement name if specified
                            if agreement_name and agmt_name.lower() != agreement_name.lower():
                                continue

                            # Get comprehensive agreement data
                            agmt_data = _get_agreement_details(agmt, mcp)
                            if "error" in agmt_data:
                                failed_reads.add("agreement details")
                            agmt_data["suffix"] = rep_suffix

                            # Add schedule info
                            agmt_data["schedule"] = agmt.get_attr_val_utf8("nsds5replicaupdateschedule")

                            # Add init status
                            agmt_data["last_init_status"] = agmt.get_attr_val_utf8("nsds5ReplicaLastInitStatus")
                            agmt_data["last_init_start"] = agmt.get_attr_val_utf8("nsds5ReplicaLastInitStart")
                            agmt_data["last_init_end"] = agmt.get_attr_val_utf8("nsds5ReplicaLastInitEnd")

                            # Add flow control info
                            agmt_data["flow_control_window"] = agmt.get_attr_val_utf8("nsds5ReplicaFlowControlWindow")
                            agmt_data["flow_control_pause"] = agmt.get_attr_val_utf8("nsds5ReplicaFlowControlPause")

                            # Analyze for issues
                            status = agmt_data.get("status", {})
                            if status.get("state") == "red":
                                findings.append(
                                    format_finding(
                                        title=f"Critical Agreement Error: {agmt_name}",
                                        severity=Severity.CRITICAL,
                                        impact="Agreement is in error state - replication is not working",
                                        details=status.get("reason", "Unknown error"),
                                        remediation="Check connectivity, credentials, and both server logs",
                                        server=target,
                                        metadata={"agreement": agmt_name, "suffix": rep_suffix},
                                    )
                                )

                            agreements_data.append(agmt_data)

                        except Exception as e:
                            failed_reads.add("agreement details")
                            mcp.logger.warning("Error getting agreement details: %s", e)
                            if agreement_name:
                                # If looking for specific agreement and error, report it
                                agreements_data.append({"name": agreement_name, "error": format_error_message(e)})
                    completed_replicas += 1

                except Exception as e:
                    failed_reads.add("replica agreements")
                    mcp.logger.warning("Error processing replica: %s", e)

            error_count = sum(1 for a in agreements_data if a.get("status", {}).get("state") == "red")
            warning_count = sum(1 for a in agreements_data if a.get("status", {}).get("state") == "amber")

            consumer_unknown = any(a.get("status", {}).get("msg", "Unknown") == "Unknown" for a in agreements_data)
            if error_count > 0:
                summary = f"CRITICAL: {error_count} agreement(s) in error state"
            elif warning_count > 0:
                summary = f"WARNING: {warning_count} agreement(s) with warnings"
            elif failed_reads:
                summary = "UNKNOWN: agreement status could not be read completely"
            elif consumer_unknown:
                summary = "UNKNOWN: consumer agreement status unavailable"
            elif agreements_data:
                summary = f"HEALTHY: {len(agreements_data)} agreement(s) operating normally"
            else:
                summary = "No agreements found matching criteria"

            return _sanitize_replication_result(mcp, {
                "type": "agreement_status",
                "server": target,
                "summary": summary,
                "filter": {
                    "agreement_name": agreement_name,
                    "suffix": suffix,
                },
                "agreement_count": len(agreements_data),
                **({"evidence_status": "partial"} if consumer_unknown else {}),
                "error_count": error_count,
                "warning_count": warning_count,
                **_read_gaps(failed_reads, bool(completed_replicas or agreements_data)),
                "agreements": agreements_data,
                "findings": findings,
            })

        except Exception as e:
            mcp.logger.error("Error getting agreement status: %s", e)
            result = format_tool_error(e, mcp, "agreement_status", server=target)
            result["agreements"] = []
            return _sanitize_replication_result(mcp, result)
        finally:
            if ds:
                try:
                    ds.close()
                except Exception:
                    pass
