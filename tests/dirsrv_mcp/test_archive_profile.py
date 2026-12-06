"""Exercise the archive profile through the same stdio entry point Goose launches."""

import json
import subprocess
import sys
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.shared.exceptions import McpError

import ldap_assistant_mcp
from ldap_assistant_mcp.main import _run_cli


FIXTURE = Path(__file__).resolve().parents[1] / "fixtures/slow_search/slow-search.tar.gz"
ARCHIVE = {"name": "private-case-label", "is_archive": True, "archive_path": str(FIXTURE),
           "instance_name": "slapd-blue"}


def test_missing_inventory_path_is_private_on_stderr(tmp_path):
    case_dir = tmp_path / "synthetic-private-case"
    case_dir.mkdir()
    missing_inventory = case_dir / "synthetic-private-inventory.json"
    result = subprocess.run(
        [sys.executable, "-m", "ldap_assistant_mcp.main", "serve-archive", "--config", str(missing_inventory)],
        cwd=tmp_path,
        env={"HOME": str(tmp_path), "PYTHONPATH": str(Path(ldap_assistant_mcp.__file__).resolve().parents[1])},
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert result.returncode == 1
    assert result.stdout == ""
    assert "config" in result.stderr.lower() or "inventory" in result.stderr.lower()
    assert case_dir.name not in result.stderr
    assert missing_inventory.name not in result.stderr


async def test_archive_profile_stdio(tmp_path):
    inventory = tmp_path / "case.json"
    inventory.write_text(json.dumps({"servers": [ARCHIVE]}))
    command = StdioServerParameters(
        command=sys.executable,
        args=["-m", "ldap_assistant_mcp.main", "serve-archive", "--config", str(inventory)],
        env={"FASTMCP_TRANSPORT": "http", "LDAP_PROVIDER": "openldap"},
    )
    async with stdio_client(command) as (read, write), ClientSession(read, write) as client:
        hello = await client.initialize()
        assert "private-case-label" not in hello.model_dump_json()
        tools = (await client.list_tools()).tools
        assert [tool.name for tool in tools] == ["investigate_slow_searches"]
        assert tools[0].annotations.readOnlyHint
        assert not (await client.list_prompts()).prompts
        assert not (await client.list_resources()).resources
        assert not (await client.list_resource_templates()).resourceTemplates
        assert (await client.call_tool("list_servers", {})).isError
        with pytest.raises(McpError):
            await client.read_resource("config://config-all")
        args = {"server_name": "archive", "start": "2026-11-29T18:00:00Z", "end": "2026-11-29T18:10:00Z"}
        reply = await client.call_tool("investigate_slow_searches", args)
        assert not reply.isError
        report = json.loads(reply.content[0].text)
        assert report == reply.structuredContent
        assert report["server"] == "archive" and report["results"]["search"]["slow"] == 2
        assert "private-case-label" not in reply.model_dump_json()
        other = await client.call_tool("investigate_slow_searches", {**args, "server_name": ARCHIVE["name"]})
        assert other.structuredContent["error_code"] == "LAMCP-CONFIG-001"


@pytest.mark.parametrize("servers", [
    [], [{"name": "live", "hostname": "localhost"}],
    [ARCHIVE, {"name": "live", "hostname": "localhost"}],
    [ARCHIVE, {**ARCHIVE, "name": "second"}],
    [{**ARCHIVE, "logs_path": "/somewhere-else"}],
])
def test_archive_profile_rejects_wrong_inventory(tmp_path, servers):
    config = tmp_path / "case.json"
    config.write_text(json.dumps({"servers": servers}))
    assert _run_cli(["serve-archive", "--config", str(config)]) == 1


@pytest.mark.parametrize("setting", ["expose_sensitive_data", "debug", "metrics_enabled"])
def test_archive_profile_rejects_conflicting_settings(tmp_path, setting):
    config = tmp_path / "case.json"
    config.write_text(json.dumps({"servers": [ARCHIVE], "settings": {setting: True}}))
    assert _run_cli(["serve-archive", "--config", str(config)]) == 1
