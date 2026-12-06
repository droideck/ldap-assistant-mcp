"""Configuration analysis tools for 389 Directory Server.

This module provides server configuration retrieval including:
- Retrieving server configuration from cn=config
- Comparing configurations between servers
- Listing plugins and their status
- Backend-specific configuration details

All tools fetch data dynamically without hardcoded attribute lists,
ensuring compatibility across different 389 DS versions.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Dict, List, Optional, Set

from lib389.backend import Backends
from lib389.config import Config
from lib389.plugins import Plugins
from lib389.replica import Replicas

from mcp.types import ToolAnnotations

from ldap_assistant_mcp.dirsrv_mcp.connection import is_offline_or_archive
from ldap_assistant_mcp.dirsrv_mcp.tools.dse_utils import find_child_dns, get_all_entry_attrs, get_dse_ldif_path
from ldap_assistant_mcp.dirsrv_mcp.tools.error_utils import format_tool_error
from ldap_assistant_mcp.dirsrv_mcp.tools.monitoring import monitor_attributes_for_output
from ldap_assistant_mcp.dirsrv_mcp.tools.replication import _role_to_string
from ldap_assistant_mcp.lib.privacy import (
    REDACTED_CONFIG_VALUE,
    config_attributes_for_output,
)

if TYPE_CHECKING:
    from ldap_assistant_mcp.dirsrv_mcp.server import DirSrvMCP

_RO = ToolAnnotations(readOnlyHint=True, idempotentHint=True, destructiveHint=False, openWorldHint=True)


def _sanitize_server_list(mcp: "DirSrvMCP", names) -> List[str]:
    """Return server names as a list.

    Server names are never sanitized — they are user-chosen config labels
    that must remain stable across tool calls.
    """
    return list(names)


def _sanitize_config_result(mcp: "DirSrvMCP", result: Dict[str, Any]) -> Dict[str, Any]:
    """Sanitize configuration result for privacy mode."""
    if not mcp.privacy_enabled:
        return result

    sanitizer = mcp.sanitizer
    sanitized = dict(result)

    # Server names are never sanitized (user-chosen config labels).
    if "error" in sanitized and isinstance(sanitized["error"], str):
        sanitized["error"] = sanitizer.sanitize_text(sanitized["error"])

    if "plugins" in sanitized and isinstance(sanitized["plugins"], list):
        # Plugin descriptions, paths and even version/vendor strings are supplied
        # by the installed plugin. Keep a stable entry alias and the on/off state.
        safe_plugins = []
        for plugin in sanitized["plugins"]:
            safe = {key: REDACTED_CONFIG_VALUE for key in plugin}
            safe["name"] = sanitizer.sanitize_dn(plugin.get("name"))
            enabled = (plugin.get("enabled") or "").lower()
            if enabled in ("on", "off"):
                safe["enabled"] = enabled
            safe_plugins.append(safe)
        sanitized["plugins"] = safe_plugins

    if "backends" in sanitized and isinstance(sanitized["backends"], list):
        sanitized["backends"] = [
            _sanitize_backend(sanitizer, b) for b in sanitized["backends"]
        ]

    return sanitized


def _sanitize_backend(sanitizer, backend: Dict[str, Any]) -> Dict[str, Any]:
    """Sanitize a backend configuration."""
    result = {}
    for key, value in backend.items():
        if key == "name":
            result[key] = "[backend]"
        elif key == "suffix":
            result[key] = sanitizer.sanitize_suffix(value)
        elif key in ("config", "statistics"):
            # Already projected when reading the backend.
            result[key] = value
        elif key == "replication" and isinstance(value, dict):
            # Keep replication status but sanitize role details
            result[key] = {
                "enabled": value.get("enabled"),
                "role": value.get("role"),
            }
        elif value is None or isinstance(value, (bool, int, float)):
            # Numbers/bools cannot carry identifiers (diagnostic counts)
            result[key] = value
        else:
            # Deny-by-default: a key this allowlist doesn't know about must
            # not pass through raw — redact it until it is explicitly vetted.
            result[key] = "[REDACTED]"
    return result


def _parse_plugin_entry(plugin) -> Dict[str, Any]:
    """Parse a plugin entry into a dictionary."""
    return {
        "name": plugin.get_attr_val_utf8("cn"),
        "enabled": plugin.get_attr_val_utf8("nsslapd-pluginEnabled"),
        "type": plugin.get_attr_val_utf8("nsslapd-pluginType"),
        "path": plugin.get_attr_val_utf8("nsslapd-pluginPath"),
        "vendor": plugin.get_attr_val_utf8("nsslapd-pluginVendor"),
        "version": plugin.get_attr_val_utf8("nsslapd-pluginVersion"),
        "description": plugin.get_attr_val_utf8("nsslapd-pluginDescription"),
    }


_get_dse_ldif_path = get_dse_ldif_path
_find_child_dns = find_child_dns
_get_all_entry_attrs = get_all_entry_attrs


def _read_config_attrs(
    ds, is_offline_archive: bool, pattern: Optional[str], *, privacy_enabled: bool,
) -> Dict[str, List[str]]:
    """Read matching non-credential cn=config attributes from LDAP or dse.ldif."""
    if is_offline_archive:
        from lib389.dseldif import DSEldif
        dse_path = _get_dse_ldif_path(ds)
        dse = DSEldif(ds, path=dse_path)
        attrs = _get_all_entry_attrs(dse, "cn=config")
    else:
        attrs = Config(ds).get_all_attrs()
    if pattern:
        needle = pattern.lower()
        attrs = {k: v for k, v in attrs.items() if needle in k.lower()}
    return config_attributes_for_output(attrs, privacy_enabled=privacy_enabled)


def _collapse_singletons(attrs: Dict[str, List[str]]) -> Dict[str, Any]:
    """Keep singleton tool values scalar and multivalued attributes as lists."""
    return {
        name: values[0] if len(values) == 1 else values
        for name, values in attrs.items()
    }


def _backend_config(attrs: Dict[str, Any], *, privacy_enabled: bool) -> Dict[str, Any]:
    attrs = {k: v for k, v in attrs.items() if k.lower() not in ("dn", "objectclass")}
    return _collapse_singletons(config_attributes_for_output(attrs, privacy_enabled=privacy_enabled))


def _list_plugins_offline(ds, enabled_only: bool = True) -> List[Dict[str, Any]]:
    """List plugins from dse.ldif using DSEldif."""
    from lib389.dseldif import DSEldif
    dse_path = _get_dse_ldif_path(ds)
    dse = DSEldif(ds, path=dse_path)

    plugins_dn = "cn=plugins,cn=config"
    plugin_dns = _find_child_dns(dse, plugins_dn)

    plugin_list: List[Dict[str, Any]] = []
    for plugin_dn in plugin_dns:
        plugin_data = {
            "name": dse.get(plugin_dn, "cn", single=True),
            "enabled": dse.get(plugin_dn, "nsslapd-pluginEnabled", single=True),
            "type": dse.get(plugin_dn, "nsslapd-pluginType", single=True),
            "path": dse.get(plugin_dn, "nsslapd-pluginPath", single=True),
            "vendor": dse.get(plugin_dn, "nsslapd-pluginVendor", single=True),
            "version": dse.get(plugin_dn, "nsslapd-pluginVersion", single=True),
            "description": dse.get(plugin_dn, "nsslapd-pluginDescription", single=True),
        }

        is_enabled = (plugin_data.get("enabled") or "").lower() == "on"
        if enabled_only and not is_enabled:
            continue

        plugin_list.append(plugin_data)

    plugin_list.sort(key=lambda p: (p.get("name") or "").lower())
    return plugin_list


def _replica_role_from_type_flags(
    rtype: Optional[str], rflags: Optional[str]
) -> str:
    """Derive replica role from nsDS5ReplicaType and nsDS5Flags.

    Mirrors lib389's Replica.get_role(): type=3 (read-write) is a supplier,
    type=2 (read-only) is a hub when flags=1 (writes changelog) and a
    consumer when flags=0.
    """
    if rtype == "3":
        return "supplier"
    if rtype == "2":
        return "hub" if rflags == "1" else "consumer"
    return "unknown"


def _get_backends_offline(
    ds, mcp: "DirSrvMCP", target: str, backend: Optional[str] = None
) -> List[Dict[str, Any]]:
    """Get backend configuration from dse.ldif using DSEldif."""
    from lib389.dseldif import DSEldif

    dse_path = _get_dse_ldif_path(ds)
    dse = DSEldif(ds, path=dse_path)

    # Build replica suffix map by scanning for replica DNs
    replica_map: Dict[str, str] = {}
    for line in dse._contents:
        if not line.startswith("dn: ") or "cn=replica" not in line:
            continue
        replica_dn = line[4:].rstrip("\n")
        suffix = dse.get(replica_dn, "nsds5replicaroot", single=True)
        if suffix:
            rtype = dse.get(replica_dn, "nsds5replicatype", single=True)
            rflags = dse.get(replica_dn, "nsds5flags", single=True)
            replica_map[suffix.lower()] = _replica_role_from_type_flags(
                rtype, rflags
            )

    ldbm_dn = "cn=ldbm database,cn=plugins,cn=config"
    backend_dns = _find_child_dns(dse, ldbm_dn)

    backend_list: List[Dict[str, Any]] = []
    for be_dn in backend_dns:
        be_suffix = dse.get(be_dn, "nsslapd-suffix", single=True)
        if be_suffix is None:
            continue  # Not a real backend entry

        be_name = dse.get(be_dn, "cn", single=True)
        if backend and be_name and be_name.lower() != backend.lower():
            continue

        backend_data: Dict[str, Any] = {
            "name": be_name,
            "suffix": be_suffix,
        }

        # All backend config attributes from DSEldif
        be_attrs = _get_all_entry_attrs(dse, be_dn)
        backend_data["config"] = _backend_config(be_attrs, privacy_enabled=mcp.privacy_enabled)

        # Index count from DSEldif
        try:
            indexes = dse.get_indexes(be_name)
            backend_data["index_count"] = len(indexes)
        except Exception:
            pass

        # Replication info from config
        if be_suffix and be_suffix.lower() in replica_map:
            backend_data["replication"] = {
                "enabled": True,
                "role": replica_map[be_suffix.lower()],
            }
        else:
            backend_data["replication"] = {"enabled": False}

        backend_list.append(backend_data)

    return backend_list


def register_config_tools(mcp: DirSrvMCP) -> None:
    """Register configuration analysis tools with the MCP server."""

    @mcp.tool(annotations=_RO, tags={"config", "live", "offline", "archive"})
    def get_server_configuration(
        pattern: Optional[str] = None,
        server_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Retrieve cn=config attributes from a live, offline, or archive server.

        Use this tool to inspect server-level configuration (nsslapd-* settings).
        For backend-specific settings, use ``get_backend_configuration`` instead.
        For comparing configs between servers, use ``compare_server_configurations``
        (cn=config level) or ``compare_dse_configs`` (full dse.ldif diff).

        Works in all modes: LIVE, OFFLINE, ARCHIVE.

        Args:
            pattern: Optional substring filter for attribute names.
                    Examples: "nsslapd-security", "cache", "log"
                    If not specified, returns all attributes.
            server_name: Target server name. Required when multiple sources are configured.

        Returns:
            Dict with ``config`` mapping attribute names to values,
            ``attribute_count``, and ``mode`` (offline/archive when applicable).
        """
        target = mcp.select_server(server_name)
        if not target:
            return {
                "type": "server_configuration",
                "error": "No server configured",
            }

        ds = None
        try:
            offline_archive = is_offline_or_archive(mcp.connection_manager, target)
            ds = mcp.connection_manager.connect(target)

            attrs = _read_config_attrs(ds, offline_archive, pattern, privacy_enabled=mcp.privacy_enabled)
            config_data = _collapse_singletons(attrs)

            result = {
                "type": "server_configuration",
                "server": target,
                "pattern": pattern,
                "attribute_count": len(config_data),
                "config": config_data,
            }
            if offline_archive:
                result["mode"] = "offline" if mcp.connection_manager.get_config(target).is_offline else "archive"

            return _sanitize_config_result(mcp, result)

        except Exception as e:
            mcp.logger.error("Error getting server configuration: %s", e)
            return _sanitize_config_result(
                mcp, format_tool_error(e, mcp, "server_configuration", server=target),
            )
        finally:
            if ds:
                try:
                    ds.close()
                except Exception:
                    pass

    @mcp.tool(annotations=_RO, tags={"config", "live", "offline", "archive"})
    def compare_server_configurations(
        server1: str,
        server2: str,
        pattern: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Compare cn=config attributes between two servers side-by-side.

        Use this tool to spot configuration drift at the cn=config level
        (e.g. different cache sizes, security settings, or thread counts).
        Both servers may be live, offline, or archive — any combination works.

        For a full dse.ldif entry-by-entry diff (plugins, indexes, backends,
        replication), use ``compare_dse_configs`` instead.

        Works in all modes: LIVE, OFFLINE, ARCHIVE.

        Args:
            server1: First server name to compare.
            server2: Second server name to compare.
            pattern: Optional substring filter for attribute names.

        Returns:
            Dict with ``differences`` (attribute + values per server),
            ``only_on_server1``, ``only_on_server2``, and ``matching_count``.
        """
        server_names = mcp.connection_manager.get_server_names()
        if server1 not in server_names:
            available = _sanitize_server_list(mcp, server_names)
            return {
                "type": "config_comparison",
                "error": f"Server not found. Available: {', '.join(available)}",
            }
        if server2 not in server_names:
            available = _sanitize_server_list(mcp, server_names)
            return {
                "type": "config_comparison",
                "error": f"Server not found. Available: {', '.join(available)}",
            }

        ds1 = None
        ds2 = None
        try:
            offline_archive1 = is_offline_or_archive(mcp.connection_manager, server1)
            offline_archive2 = is_offline_or_archive(mcp.connection_manager, server2)
            ds1 = mcp.connection_manager.connect(server1)
            ds2 = mcp.connection_manager.connect(server2)

            # Compare readable attributes before masking values so drift remains visible.
            values1 = _read_config_attrs(ds1, offline_archive1, pattern, privacy_enabled=False)
            values2 = _read_config_attrs(ds2, offline_archive2, pattern, privacy_enabled=False)

            # Find differences
            differences: List[Dict[str, Any]] = []
            only_on_server1: List[str] = []
            only_on_server2: List[str] = []
            matching_count = 0

            all_keys: Set[str] = set(values1.keys()) | set(values2.keys())

            for attr in sorted(all_keys):
                in_1 = attr in values1
                in_2 = attr in values2

                if in_1 and in_2:
                    if values1[attr] != values2[attr]:
                        differences.append({
                            "attribute": attr,
                            server1: REDACTED_CONFIG_VALUE if mcp.privacy_enabled else values1[attr],
                            server2: REDACTED_CONFIG_VALUE if mcp.privacy_enabled else values2[attr],
                        })
                    else:
                        matching_count += 1
                elif in_1:
                    only_on_server1.append(attr)
                else:
                    only_on_server2.append(attr)

            return _sanitize_config_result(mcp, {
                "type": "config_comparison",
                "server1": server1,
                "server2": server2,
                "pattern": pattern,
                "differences": differences,
                "only_on_server1": only_on_server1,
                "only_on_server2": only_on_server2,
                "matching_count": matching_count,
            })

        except Exception as e:
            mcp.logger.error("Error comparing configurations: %s", e)
            return _sanitize_config_result(
                mcp, format_tool_error(e, mcp, "config_comparison", server1=server1, server2=server2),
            )
        finally:
            if ds1:
                try:
                    ds1.close()
                except Exception:
                    pass
            if ds2:
                try:
                    ds2.close()
                except Exception:
                    pass

    @mcp.tool(annotations=_RO, tags={"config", "live", "offline", "archive"})
    def list_plugins(
        enabled_only: bool = True,
        server_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        """List server plugins with their enabled/disabled status.

        Use this tool to audit which plugins are active (MemberOf, Referential
        Integrity, DNA, etc.) or to verify plugin configuration after changes.

        Works in all modes: LIVE, OFFLINE, ARCHIVE.

        Args:
            enabled_only: If True, only return enabled plugins. Default True.
            server_name: Target server name. Required when multiple sources are configured.

        Returns:
            Dict with ``plugins`` list (name, type, enabled, path, version)
            and ``count``.
        """
        target = mcp.select_server(server_name)
        if not target:
            return {
                "type": "plugin_list",
                "error": "No server configured",
            }

        ds = None
        try:
            offline_archive = is_offline_or_archive(mcp.connection_manager, target)
            ds = mcp.connection_manager.connect(target)

            if offline_archive:
                plugin_list = _list_plugins_offline(ds, enabled_only)
            else:
                plugin_list = []
                plugins = Plugins(ds)
                for plugin in plugins.list():
                    try:
                        plugin_data = _parse_plugin_entry(plugin)
                        is_enabled = (plugin_data.get("enabled") or "").lower() == "on"
                        if enabled_only and not is_enabled:
                            continue
                        plugin_list.append(plugin_data)
                    except Exception as e:
                        mcp.logger.debug("Error parsing plugin: %s", e)
                plugin_list.sort(key=lambda p: (p.get("name") or "").lower())

            result = {
                "type": "plugin_list",
                "server": target,
                "enabled_only": enabled_only,
                "count": len(plugin_list),
                "plugins": plugin_list,
            }
            if offline_archive:
                result["mode"] = "offline" if mcp.connection_manager.get_config(target).is_offline else "archive"

            return _sanitize_config_result(mcp, result)

        except Exception as e:
            mcp.logger.error("Error listing plugins: %s", e)
            return _sanitize_config_result(
                mcp, format_tool_error(e, mcp, "plugin_list", server=target),
            )
        finally:
            if ds:
                try:
                    ds.close()
                except Exception:
                    pass

    @mcp.tool(annotations=_RO, tags={"config", "live", "offline", "archive"})
    def get_backend_configuration(
        backend: Optional[str] = None,
        server_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Retrieve backend configuration, cache settings, and replication role.

        Use this tool to inspect per-backend settings (cache sizes, suffix
        mapping, index counts, replication role). For server-level cn=config
        settings, use ``get_server_configuration`` instead.

        Works in all modes: LIVE, OFFLINE, ARCHIVE.

        Args:
            backend: Specific backend name (e.g., 'userroot').
                    If not specified, returns all backends.
            server_name: Target server name. Required when multiple sources are configured.

        Returns:
            Dict with ``backends`` list, each containing name, suffix,
            config attributes, index_count, and replication status.
        """
        target = mcp.select_server(server_name)
        if not target:
            return {
                "type": "backend_configuration",
                "error": "No server configured",
            }

        ds = None
        try:
            offline_archive = is_offline_or_archive(mcp.connection_manager, target)
            ds = mcp.connection_manager.connect(target)

            if offline_archive:
                backend_list = _get_backends_offline(ds, mcp, target, backend)
            else:
                backends_obj = Backends(ds)

                # Get replica info.  _role_to_string keeps the vocabulary in
                # sync with the offline path ("supplier"/"hub"/"consumer"),
                # not the raw enum repr ("ReplicaRole.SUPPLIER").
                replica_suffixes: Dict[str, str] = {}
                try:
                    replicas = Replicas(ds)
                    for replica in replicas.list():
                        suffix = replica.get_suffix()
                        role = replica.get_role()
                        replica_suffixes[suffix.lower()] = _role_to_string(role)
                except Exception as e:
                    mcp.logger.debug("Could not get replication info: %s", e)

                backend_list = []

                for be in backends_obj.list():
                    be_name = be.get_attr_val_utf8("cn")

                    if backend and be_name.lower() != backend.lower():
                        continue

                    be_suffix = be.get_attr_val_utf8("nsslapd-suffix")

                    # Get all backend attributes dynamically
                    backend_data: Dict[str, Any] = {
                        "name": be_name,
                        "suffix": be_suffix,
                    }

                    # Get all backend config attributes
                    try:
                        all_attrs = be.get_all_attrs()
                        backend_data["config"] = _backend_config(all_attrs, privacy_enabled=mcp.privacy_enabled)
                    except Exception as e:
                        mcp.logger.debug("Error getting backend config: %s", e)

                    # Get monitor stats
                    try:
                        monitor = be.get_monitor()
                        status = monitor.get_status()
                        backend_data["statistics"] = monitor_attributes_for_output(
                            status, privacy_enabled=mcp.privacy_enabled,
                        )
                    except Exception as e:
                        mcp.logger.debug("Error getting monitor stats: %s", e)

                    # Index count
                    try:
                        indexes = be.get_indexes()
                        backend_data["index_count"] = len(list(indexes.list()))
                    except Exception as e:
                        mcp.logger.debug("Error getting index count: %s", e)

                    # Replication status
                    if be_suffix and be_suffix.lower() in replica_suffixes:
                        backend_data["replication"] = {
                            "enabled": True,
                            "role": replica_suffixes[be_suffix.lower()],
                        }
                    else:
                        backend_data["replication"] = {"enabled": False}

                    backend_list.append(backend_data)

            if backend and not backend_list:
                return _sanitize_config_result(mcp, {
                    "type": "backend_configuration",
                    "server": target,
                    "error": f"Backend '{backend}' not found",
                })

            result = {
                "type": "backend_configuration",
                "server": target,
                "backends": backend_list,
            }
            if offline_archive:
                result["mode"] = "offline" if mcp.connection_manager.get_config(target).is_offline else "archive"

            return _sanitize_config_result(mcp, result)

        except Exception as e:
            mcp.logger.error("Error getting backend configuration: %s", e)
            return _sanitize_config_result(
                mcp, format_tool_error(e, mcp, "backend_configuration", server=target),
            )
        finally:
            if ds:
                try:
                    ds.close()
                except Exception:
                    pass
