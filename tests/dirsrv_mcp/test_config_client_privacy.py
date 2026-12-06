"""Check configuration disclosure at the MCP client boundary, using synthetic data."""

import json
import sys
from unittest.mock import MagicMock, patch

import pytest
from fastmcp import Client
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.shared.exceptions import McpError

from ldap_assistant_mcp.core import LDAPServerConfig, MCPSettings
from ldap_assistant_mcp.dirsrv_mcp.server import DirSrvMCP


@pytest.fixture(params=[False, True], ids=["private", "exposed"])
def sources(request, tmp_path, monkeypatch, config_scope):
    expose = request.param
    monkeypatch.setenv("LDAP_SERVERS_CONFIG", "")
    configs = [LDAPServerConfig(name="live", hostname="localhost", port=389)]
    raw = {}
    for name in ("live", "offline", "archive"):
        attrs = {
            "cn": ["config"],
            "description": [f"ordinary {name} description", "second value"],
            "nsslapd-localuser": [f"service-{name}"],
            "passwordMaxAge": ["86400"],
            "nsslapd-rootpw": [f"credential-marker-{name}"],
            "nsDS5ReplicaCredentials;binary": ["credential-marker-same"],
            "dnaRemoteBindCred": ["credential-marker-dna"],
            "2.5.4.35;binary": ["credential-marker-oid"],
            f"{name}Passphrase": ["credential-marker-one-sided"],
        }
        raw[name] = attrs
        if name == "live":
            continue
        folder = tmp_path / name / "etc" / "dirsrv" / "slapd-test"
        folder.mkdir(parents=True)
        ldif = "dn: cn=config\n" + "".join(
            f"{attr}: {v}\n" for attr, values in attrs.items() for v in values
        )
        ldif += (
            "\ndn: cn=custom-module,cn=plugins,cn=config\n"
            "cn: custom-module\nnsslapd-pluginEnabled: on\n"
            "nsslapd-pluginDescription: custom module description\n"
            "nsslapd-pluginVendor: custom vendor\n"
            "\ndn: cn=store,cn=ldbm database,cn=plugins,cn=config\n"
            "cn: store\nnsslapd-suffix: dc=example\n"
            "description: backend description\ncustomSecret: credential-marker-backend\n\n"
        )
        ldif += ("dn: cn=replication-test,cn=config\ncn: replication-test\n"
                 f"nsDS5ReplicaCredentials: credential-marker-{name}\n\n")
        if name == "archive":
            ldif += "dn: cn=customer-store,cn=plugins,cn=config\ncn: customer-store\n\n"
        (folder / "dse.ldif").write_text(ldif)
        if name == "archive":
            configs.append(LDAPServerConfig(name=name, hostname="archive", port=0,
                                           is_archive=True, config_path=str(folder)))
        else:
            offline = MagicMock(dse_ldif_path=str(folder / "dse.ldif"))
            configs.append(LDAPServerConfig(name=name, hostname="localhost", port=0,
                                           is_local=True, is_offline=True, serverid="test"))

    server = DirSrvMCP(servers=[cfg for cfg in configs if cfg.name in config_scope], include_env_fallback=False,
                       settings=MCPSettings(expose_sensitive_data=expose))
    connect = server.connection_manager.connect
    live = MagicMock()
    def connect_fixture(name):
        if name == "archive":
            return connect(name)
        return offline if name == "offline" else live

    monkeypatch.setattr(server.connection_manager, "connect", connect_fixture)
    config = MagicMock()
    config.get_all_attrs.return_value = {
        k: [v.encode() for v in vs] for k, vs in raw["live"].items()
    }
    config.get_attr_vals.side_effect = lambda k: config.get_all_attrs.return_value.get(k, [])
    config.get_all_attrs.return_value["userPKCS12"] = [b"\xff"]
    with patch("ldap_assistant_mcp.dirsrv_mcp.tools.config.Config", return_value=config), \
         patch("ldap_assistant_mcp.dirsrv_mcp.server.Config", return_value=config):
        yield server, expose


@pytest.fixture
def config_scope():
    return ("live", "archive", "offline")


def client_payload(result):
    """Both MCP result representations must carry the same safe payload."""
    assert len(result.content) == 1
    data = json.loads(result.content[0].text)
    assert data == result.structured_content
    assert "error" not in data
    return data


def assert_no_credentials(data):
    text = json.dumps(data).lower()
    for marker in ("credential-marker", "nsslapd-rootpw", "nsds5replicacredentials",
                   "livepassphrase", "archivepassphrase", "offlinepassphrase", "customsecret",
                   "userpkcs12", "dnaremotebindcred", "2.5.4.35"):
        assert marker not in text


@pytest.mark.parametrize("source", ["live", "offline", "archive"])
async def test_config_tool(sources, source):
    server, expose = sources
    async with Client(server) as client:
        data = client_payload(await client.call_tool("get_server_configuration", {"server_name": source}))
        assert_no_credentials(data)
        assert data["attribute_count"] == len(data["config"]) == 4
        text = json.dumps(data)
        for value in (f"ordinary {source} description", f"service-{source}", "86400"):
            assert (value in text) is expose
        filtered = client_payload(await client.call_tool(
            "get_server_configuration", {"server_name": source, "pattern": "rootpw"}
        ))
        assert filtered["config"] == {} and filtered["attribute_count"] == 0


@pytest.mark.parametrize("config_scope", [("live",)])
@pytest.mark.parametrize("uri", ["config://config-all", "ldap://live/config",
                                 "config://config-attribute/description",
                                 "config://config-attribute/nsslapd-localuser"])
async def test_config_resource(sources, uri):
    server, expose = sources
    async with Client(server) as client:
        contents = await client.read_resource(uri)
    assert len(contents) == 1
    data = json.loads(contents[0].text)
    assert_no_credentials(data)
    if "attrs" in data:
        attrs = {k.lower(): v for k, v in data["attrs"].items()}
        assert len(attrs) == 4
        assert attrs["passwordmaxage"] == (["86400"] if expose else ["[REDACTED]"])
    else:
        assert data["value"] == data["values"][0]
    text = contents[0].text
    if "attrs" in data or data["attribute"] == "description":
        assert ("ordinary live description" in text) is expose
        assert ("second value" in text) is expose
    if "attrs" in data or data["attribute"] == "nsslapd-localuser":
        assert ("service-live" in text) is expose


@pytest.mark.parametrize("config_scope", [("live",)])
async def test_single_resource_refuses_credentials_and_preserves_absence(sources):
    server, _ = sources
    async with Client(server) as client:
        for name in ("nsDS5ReplicaCredentials;binary", "2.5.4.35", "dnaRemoteBindCred"):
            with pytest.raises(McpError, match="credential attribute"):
                await client.read_resource(f"config://config-attribute/{name}")
        contents = await client.read_resource("config://config-attribute/absent")
        data = json.loads(contents[0].text)
        assert data["values"] == [] and data["value"] is None


@pytest.mark.parametrize(("tool", "left"), [
    ("compare_server_configurations", "live"), ("compare_dse_configs", "offline"),
])
async def test_config_comparisons(sources, tool, left):
    server, expose = sources
    async with Client(server) as client:
        data = client_payload(await client.call_tool(tool, {"server1": left, "server2": "archive"}))
    assert_no_credentials(data)
    if tool == "compare_server_configurations":
        assert data["matching_count"] == 2
        assert data["only_on_server1"] == data["only_on_server2"] == []
        diff = data["differences"]
    else:
        assert len(data["differences"]) == 1
        assert data["matching_count"] == 3
        diff = data["differences"][0]["different_values"]
        assert len(data["only_in_server2"]) == 1
        assert ("customer-store" in json.dumps(data)) is expose
    assert {d["attribute"] for d in diff} == {"description", "nsslapd-localuser"}
    for source in (left, "archive"):
        assert (f"ordinary {source} description" in json.dumps(diff)) is expose


@pytest.mark.parametrize("source", ["offline", "archive"])
async def test_backend_config(sources, source):
    server, expose = sources
    async with Client(server) as client:
        data = client_payload(await client.call_tool("get_backend_configuration", {"server_name": source}))
    assert_no_credentials(data)
    attrs = data["backends"][0]["config"]
    assert attrs["description"] == ("backend description" if expose else "[REDACTED]")


async def test_plugin_status_survives_private_configuration(sources):
    server, expose = sources
    async with Client(server) as client:
        data = client_payload(await client.call_tool("list_plugins", {"server_name": "archive"}))
    assert data["count"] == 1 and data["plugins"][0]["enabled"] == "on"
    for value in ("custom-module", "custom vendor", "custom module description"):
        assert (value in json.dumps(data)) is expose


async def test_live_backend_and_monitor(sources):
    server, expose = sources
    backend = MagicMock()
    backend.get_attr_val_utf8.side_effect = {"cn": "store", "nsslapd-suffix": "dc=example"}.get
    backend.get_all_attrs.return_value = {
        "description": [b"backend description"], "customSecret": [b"\xff"],
    }
    statistics = {"entrycachehits": ["23"], "dbfilename-1": ["customer-store/index.db"],
                  "nsDS5ReplicaCredentials": ["credential-marker-stats"]}
    backend.get_monitor.return_value.get_status.return_value = statistics
    monitor = MagicMock()
    monitor.get_all_attrs_json.return_value = json.dumps({
        "type": "entry", "dn": "cn=monitor", "attrs": statistics,
    })
    with patch("ldap_assistant_mcp.dirsrv_mcp.tools.config.Backends") as backends, \
         patch("ldap_assistant_mcp.dirsrv_mcp.tools.config.Replicas"), \
         patch("ldap_assistant_mcp.dirsrv_mcp.tools.monitoring.Monitor", return_value=monitor):
        backends.return_value.list.return_value = [backend]
        async with Client(server) as client:
            data = client_payload(await client.call_tool("get_backend_configuration", {"server_name": "live"}))
            monitor_data = client_payload(await client.call_tool("run_monitor", {"server_name": "live"}))
    assert_no_credentials(data)
    assert_no_credentials(monitor_data)
    backend = data["backends"][0]
    assert backend["config"]["description"] == ("backend description" if expose else "[REDACTED]")
    for response in (backend["statistics"], monitor_data["item"]):
        assert "23" in json.dumps(response)
        assert ("customer-store/index.db" in json.dumps(response)) is expose


@pytest.mark.parametrize("expose", [False, True], ids=["default", "exposed"])
async def test_stdio_config_response(tmp_path, expose):
    """Exercise the normal process entry point and inspect the MCP SDK's wire fields."""
    config_dir = tmp_path / "slapd-test"
    config_dir.mkdir()
    (config_dir / "dse.ldif").write_text(
        "dn: cn=config\nnsslapd-localuser: synthetic-service\n"
        "nsslapd-rootpw: credential-marker-stdio\n\n"
    )
    inventory = tmp_path / "inventory.json"
    inventory.write_text(json.dumps({"servers": [
        {"name": "fixture", "is_archive": True, "config_path": str(config_dir)}
    ]}))
    env = {"LDAP_SERVERS_CONFIG": str(inventory)}
    if expose:
        env["LDAP_MCP_EXPOSE_SENSITIVE_DATA"] = "true"
    process = StdioServerParameters(command=sys.executable, args=["-m", "ldap_assistant_mcp.main"],
                                    cwd=tmp_path, env=env)
    async with stdio_client(process) as (reader, writer):
        async with ClientSession(reader, writer) as session:
            await session.initialize()
            result = await session.call_tool("get_server_configuration", {"server_name": "fixture"})

    assert not result.isError and len(result.content) == 1
    data = json.loads(result.content[0].text)
    assert data == result.structuredContent
    assert_no_credentials(result.model_dump(mode="json"))
    assert data["attribute_count"] == 1
    assert data["config"] == {"nsslapd-localuser": "synthetic-service" if expose else "[REDACTED]"}
