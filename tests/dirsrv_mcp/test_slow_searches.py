"""Replay the two SOS archives through the public CLI and MCP tool."""

import gzip
import hashlib
import json
import re
import shutil
import tarfile
from datetime import datetime
from pathlib import Path

from fastmcp import Client
import pytest

from ldap_assistant_mcp.dirsrv_mcp.server import DirSrvMCP
from ldap_assistant_mcp.main import _run_cli


FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "slow_search"
LOG_DIR = Path("var/log/dirsrv/slapd-blue")
ROTATION = "access.20261129-102000.gz"
START = "2026-11-29T18:00:00Z"
END = "2026-11-29T18:10:00Z"
ARGS = {"server_name": "archive-a", "start": START, "end": END}


def inventory(tmp_path, archive, **overrides):
    server = {"name": "archive-a", "hostname": "archive", "is_archive": True,
              "archive_path": str(archive), "instance_name": "slapd-blue", **overrides}
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps({"servers": [server], "settings": {"expose_sensitive_data": False}}))
    return path


def cli(config, capsys, *, alias="archive-a", start=START, end=END, rc=0, as_json=True):
    args = ["slow-searches", "--config", str(config), "--server", alias, "--start", start, "--end", end]
    assert _run_cli(args + (["--json"] if as_json else [])) == rc
    output = capsys.readouterr().out
    return json.loads(output) if as_json else output


def extract(tmp_path, case):
    tree = tmp_path / "input"
    with tarfile.open(FIXTURES / f"slow-{case}.tar.gz") as tar:
        tar.extractall(tree, filter="data")
    return tree


def convert_rotation(tree):
    """Use the same five completions in pretty JSON and keep the traditional current file."""
    path = tree / LOG_DIR / ROTATION
    records = []
    for line in gzip.decompress(path.read_bytes()).decode().splitlines():
        stamp, body = line[1:].split("] ", 1)
        # DS emits nine fractional digits, datetime accepts six.
        dt = datetime.strptime(stamp[:-9] + stamp[-6:], "%d/%b/%Y:%H:%M:%S.%f %z")
        action = body.split()[2]
        record = {"gm_time": dt.isoformat(), "operation": action, "private": "SyntheticMapleValue"}
        if action == "RESULT":
            fields = dict(re.findall(r"(\w+)=(\S+)", body))
            record.update(tag=int(fields["tag"]), etime=fields["etime"], err=0)
            if "notes" in fields:
                record["notes"] = [{"note": fields["notes"]}]
        records.append(json.dumps(record, indent=2) + "\n")
    path.write_bytes(gzip.compress("".join(records).encode()))


@pytest.mark.parametrize("case,slow,max_time", [("search", 2, 4.2), ("bind", 0, 0.018)])
@pytest.mark.parametrize("pretty", [False, True], ids=["traditional-tarball", "json-rotation"])
async def test_archive_finding_and_source_references(tmp_path, capsys, case, slow, max_time, pretty):
    tree = extract(tmp_path, case)
    archive = FIXTURES / f"slow-{case}.tar.gz"
    if pretty:
        convert_rotation(tree)
        archive = tree
    config = inventory(tmp_path, archive)
    report = cli(config, capsys)
    server = DirSrvMCP(config_path=str(config), include_env_fallback=False)
    async with Client(server) as client:
        response = await client.call_tool("investigate_slow_searches", ARGS)
        assert response.data == report
        aggregate = (await client.call_tool("analyze_access_log", {
            "server_name": "archive-a", "time_range": f"{START} to {END}", "include_archived_logs": True,
        })).data
    assert aggregate["slow_operation_summary"]["count"] == 2
    assert aggregate["result_timing"]["results"] == report["results"]
    assert report["finding"].startswith(f"{slow} of 3 timed searches")
    assert report["evidence_status"] == "complete"
    assert report["gaps"] == {}
    search = report["results"]["search"]
    assert (search["completed"], search["timed"], search["slow"], search["max_etime"]) == (3, 3, slow, max_time)
    assert search["slow_with_index_note"] == (1 if slow else 0)
    assert report["results"]["bind"]["slow"] == 2 - slow
    text = cli(config, capsys, as_json=False)
    assert report["finding"] in text
    for private in ["SyntheticMapleValue", "dc=example", "slapd-blue", str(tmp_path)]:
        assert private not in text and private not in json.dumps(report)

    # Resolve every citation against the selected archive independently of the collector.
    # This also verifies the fast search completions that support the negative finding.
    raw = gzip.decompress((tree / LOG_DIR / ROTATION).read_bytes())
    lines = raw.decode().splitlines()
    samples = []
    for kind, tag in [("search", 101), ("bind", 97)]:
        refs = report["results"][kind]["references"]
        for category, group in refs.items():
            for ref in group:
                source = report["sources"][ref["source"]]
                assert source == {"file": ROTATION, "sha256": hashlib.sha256(raw).hexdigest()}
                start, end = ref["first_line"], ref["last_line"]
                excerpt = "\n".join(lines[start - 1:end])
                if pretty:
                    assert end > start
                    row = json.loads(excerpt)
                    assert row["operation"] == "RESULT" and row["tag"] == tag
                    assert datetime.fromisoformat(START) <= datetime.fromisoformat(row["gm_time"]) <= datetime.fromisoformat(END)
                    etime = float(row["etime"])
                    notes = [n["note"] for n in row.get("notes", [])]
                else:
                    assert start == end
                    assert " RESULT " in excerpt and f" tag={tag} " in excerpt
                    etime = float(re.search(r" etime=([\d.]+)", excerpt)[1])
                    notes = ["A"] if " notes=A" in excerpt else []
                assert etime == ref["etime"] and notes == ref["index_notes"]
                assert (category == "slow") == (etime > 1)
                assert f"{ROTATION}:{start}" in text
                samples.append(start)
    assert len(set(samples)) == 5
    if not pretty:
        assert sorted(samples) == [4, 6, 8, 10, 12]


def test_gaps_and_rotation_only(tmp_path, capsys):
    tree = extract(tmp_path, "search")
    logs = tree / LOG_DIR
    (logs / "access").unlink()
    config = inventory(tmp_path, tree)
    assert cli(config, capsys)["results"]["search"]["slow"] == 2
    row = {"operation": "RESULT", "tag": "101", "local_time": START, "etime": 1}
    extras = [row, {**row, "etime": None}, {**row, "etime": "NaN"}, {**row, "tag": None},
              {**row, "local_time": None, "etime": 9}, {"tag": 101, "etime": 5, "local_time": START}]
    (logs / "access").write_text("".join(json.dumps(entry) + "\n" for entry in extras) + "{bad}\n")
    (logs / "access.20261129-102100.gz").write_bytes(b"broken gzip")
    report = cli(config, capsys, rc=2)
    assert report["evidence_status"] == "partial"
    assert report["gaps"] == {"untimed_searches": 2, "undated_results": 1, "unknown_result_tags": 1,
                              "malformed_records": 2, "unreadable_files": 1}
    search = report["results"]["search"]
    assert (search["slow"], search["timed"], search["completed"]) == (2, 4, 6)
    assert report["finding"].startswith("2 of 4 timed searches")
    for path in logs.glob("access*"):
        path.unlink()
    assert "No access log" in cli(config, capsys, rc=2)["error"]


def test_scope_errors(tmp_path, capsys):
    tree = extract(tmp_path, "bind")
    config = inventory(tmp_path, tree)
    assert cli(config, capsys, alias="slapd-blue", rc=2)["error_code"] == "LAMCP-CONFIG-001"
    assert cli(config, capsys, start=END, end=START, rc=2)["error_code"] == "LAMCP-INPUT-001"
    assert cli(config, capsys, start="last 24h", rc=2)["error_code"] == "LAMCP-INPUT-001"
    assert cli(config, capsys, start="2026-11-29T18:00", rc=2)["error_code"] == "LAMCP-INPUT-001"
    empty = cli(config, capsys, start="2020-01-01T00:00Z", end="2020-01-02T00:00Z", rc=2)
    assert empty["evidence_status"] == "unavailable" and empty["gaps"] == {"no_in_window_results": 1}
    assert "instance_name" in cli(inventory(tmp_path, tree, instance_name="slapd-absent"), capsys, rc=2)["error"]
    mismatch = inventory(tmp_path, tree, logs_path=str(tree / "var/log/dirsrv/slapd-green"))
    assert "disagree" in cli(mismatch, capsys, rc=2)["error"]


def test_multiple_sos_reports_require_explicit_selection(tmp_path, capsys):
    case_dir = tmp_path / "case"
    for case, expected_slow in [("bind", 0), ("search", 2)]:
        report_dir = case_dir / f"sosreport-{case}"
        with tarfile.open(FIXTURES / f"slow-{case}.tar.gz") as tar:
            tar.extractall(report_dir, filter="data")

        selected = cli(inventory(tmp_path, report_dir), capsys)
        assert selected["evidence_status"] == "complete"
        assert selected["results"]["search"]["slow"] == expected_slow

    ambiguous = cli(inventory(tmp_path, case_dir), capsys, rc=2)
    assert ambiguous["evidence_status"] == "unavailable"
    assert ambiguous["error"]
    assert "results" not in ambiguous


def test_select_extracted_report_beside_tarball(tmp_path, capsys):
    report_dir = extract(tmp_path, "search").rename(tmp_path / "sosreport-[1]")
    tarball = tmp_path / "attachment-2.tar.gz"
    shutil.copyfile(FIXTURES / "slow-bind.tar.gz", tarball)

    ambiguous = cli(inventory(tmp_path, tmp_path), capsys, rc=2)
    assert ambiguous["evidence_status"] == "unavailable"
    assert "archive_path" in ambiguous["error"]
    assert cli(inventory(tmp_path, report_dir), capsys)["results"]["search"]["slow"] == 2
    assert cli(inventory(tmp_path, tarball), capsys)["results"]["search"]["slow"] == 0


def test_reference_cap_preserves_counts_and_late_slow_result(tmp_path, capsys):
    tree = extract(tmp_path, "bind")
    logs = tree / LOG_DIR
    (logs / ROTATION).unlink()
    row = {"operation": "RESULT", "tag": 101, "date": START, "etime": 0.2}
    rows = [row] * 32 + [{**row, "etime": 1.2}] * 10 + [{**row, "etime": 4.5}]
    path = logs / "access"
    path.write_text("".join(json.dumps(entry) + "\n" for entry in rows))
    report = cli(inventory(tmp_path, tree), capsys)
    stats = report["results"]["search"]
    assert (stats["slow"], stats["timed"], stats["max_etime"]) == (11, 43, 4.5)
    assert len(stats["references"]["within_threshold"]) < 32
    ref = stats["references"]["slow"][-1]
    assert (ref["first_line"], ref["etime"]) == (43, 4.5)
    original = report["sources"][ref["source"]]["sha256"]
    assert original == hashlib.sha256(path.read_bytes()).hexdigest()
    path.write_bytes(path.read_bytes() + b"\n")
    assert original != hashlib.sha256(path.read_bytes()).hexdigest()


def test_window_keeps_ds_nanosecond_boundaries(tmp_path, capsys):
    tree = extract(tmp_path, "bind")
    logs = tree / LOG_DIR
    (logs / ROTATION).unlink()
    # Both endpoints fall in one microsecond, with different UTC offsets.
    rows = [f"[29/Nov/2026:10:00:00.{ns:09} -0800] conn=1 op=1 RESULT err=0 tag=101 nentries=1 etime=1.1\n"
            for ns in (0, 1, 2, 3, 4)]
    (logs / "access").write_text("".join(rows))
    config = inventory(tmp_path, tree)
    report = cli(config, capsys, start="2026-11-29T10:00:00.000000001-08:00", end="2026-11-29T18:00:00.000000003Z")
    refs = report["results"]["search"]["references"]["slow"]
    assert [ref["first_line"] for ref in refs] == [2, 3, 4]
    assert cli(config, capsys, start="2026-11-29T18:00:00.000000005Z",
               end="2026-11-29T18:00:00.000000001Z", rc=2)["error_code"] == "LAMCP-INPUT-001"
