"""Exercise the installed MCP entry point with a case-scoped inventory."""

import json
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def test_case_stdio(tmp_path):
    archives = []
    for alias in ("supplier-a", "supplier-b"):
        config_dir = tmp_path / alias / "etc" / "dirsrv" / "slapd-case"
        config_dir.mkdir(parents=True)
        (config_dir / "dse.ldif").write_text(
            f"dn: cn=config\nnsslapd-localuser: private-{alias}\n\n"
        )
        archives.append({
            "name": alias, "is_archive": True, "archive_path": alias,
            "instance_ref": alias, "captured_at": "2026-11-29T18:00:00Z",
        })
    live = {"name": "current", "ldap_url": "ldaps://127.0.0.1:1",
            "auth_method": "anonymous", "instance_ref": "supplier-b"}
    inventory = tmp_path / "inventory.json"
    inventory.write_text(json.dumps({"servers": [*archives, live]}))
    process = StdioServerParameters(
        command=str(Path(sys.executable).with_name("ldap-assistant-mcp")),
        cwd=tmp_path, env={"LDAP_SERVERS_CONFIG": str(inventory)},
    )
    async with stdio_client(process) as (read, write), ClientSession(read, write) as client:
        await client.initialize()
        discovery = await client.call_tool("list_servers", {})
        rows = {row["name"]: row for row in discovery.structuredContent["servers"]}
        assert {name: row["mode"] for name, row in rows.items()} == {
            "supplier-a": "archive", "supplier-b": "archive", "current": "live",
        }
        assert rows["current"]["instance_ref"] == rows["supplier-b"]["instance_ref"]
        assert (await client.call_tool("collect_case_snapshot", {})).isError

        result = await client.call_tool("compare_server_configurations", {
            "server1": "supplier-a", "server2": "supplier-b", "pattern": "nsslapd-localuser",
        })
        assert not result.isError
        data = result.structuredContent
        assert data == json.loads(result.content[0].text)
        assert data["source_inventory"] == {
            a["name"]: {"mode": "archive", "instance_ref": a["instance_ref"], "captured_at": a["captured_at"]}
            for a in archives
        }
        assert [diff["attribute"] for diff in data["differences"]] == ["nsslapd-localuser"]
        assert "private-supplier" not in result.model_dump_json()
