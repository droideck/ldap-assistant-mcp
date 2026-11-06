import json
import threading
from uuid import uuid4

from ldap_assistant_mcp.main import main
from ldap_assistant_mcp.metrics.events import CallStarted, RunStarted
from ldap_assistant_mcp.metrics.reporting import build_report, render_text
from ldap_assistant_mcp.metrics.storage import JsonlWriter


def event():
    return RunStarted(run_id=uuid4(), package_version='0.5.0')


def test_exclusive_writer_and_permissions(tmp_path):
    path = tmp_path / 'events'
    one, two = JsonlWriter(str(path), 10000), JsonlWriter(str(path), 10000)
    one.start()
    try:
        two.start()
        assert two.reason == 'writer_conflict'
        assert one.submit(event()).done.wait(1)
    finally:
        one.close()
        two.close()
    before = path.read_bytes()
    path.chmod(0o644)
    three = JsonlWriter(str(path), 10000)
    three.start()
    assert three.reason == 'unsafe_file'
    assert path.read_bytes() == before
    link = tmp_path / 'link'
    link.symlink_to(path)
    four = JsonlWriter(str(link), 10000)
    four.start()
    assert four.reason == 'open_failed'
    assert path.read_bytes() == before


def test_queue_exhaustion_drains_accepted_records(tmp_path, monkeypatch):
    writer = JsonlWriter(str(tmp_path / 'events'), 10000, queue_size=1)
    entered, release = threading.Event(), threading.Event()
    original = writer._write
    def slow(data):
        entered.set()
        release.wait(2)
        return original(data)
    monkeypatch.setattr(writer, '_write', slow)
    writer.start()
    a = writer.submit(event())
    assert entered.wait(1)
    b = writer.submit(event())
    c = writer.submit(event())
    assert writer.reason == 'queue_full'
    assert c.done.is_set() and c.written is False
    release.set()
    writer.close()
    assert a.written and b.written
    assert writer.dropped == 1


def test_short_write_preserves_file_and_stops(tmp_path, monkeypatch):
    writer = JsonlWriter(str(tmp_path / 'events'), 10000)
    writer.start()
    import os
    original = os.write
    monkeypatch.setattr('ldap_assistant_mcp.metrics.storage.os.write', lambda fd, data: original(fd, data[:5]))
    receipt = writer.submit(event())
    assert receipt.done.wait(1)
    writer.close()
    assert writer.reason == 'write_failed'
    assert not receipt.written
    assert len((tmp_path / 'events').read_bytes()) == 5


def test_import_deduplication_interruption_and_untrusted_data(tmp_path):
    path = tmp_path / 'events'
    run = event()
    start = CallStarted(run_id=run.run_id, package_version='0.5.0', session_id=uuid4(),
                        call_id=uuid4(), tool='analyze_access_log', category='logs', mode='archive')
    path.write_text(run.model_dump_json() + '\n' + start.model_dump_json() + '\n')
    report = build_report([path, path])
    assert report['diagnostics']['attempts'] == 1
    assert report['issues']['duplicate_events'] == 2
    assert report['issues']['unfinished_calls'] == 1
    assert report['issues']['runs_missing_stop'] == 1
    assert report['data_quality'] == 'incomplete'
    with path.open('a') as stream:
        stream.write('{"schema_version":99,"secret":"CUSTOMER_CANARY"}\n')
        stream.write('CUSTOMER_CANARY\n')
        stream.write('x' * 70000 + '\n')
        stream.write(run.model_dump_json()[:-1] + ',"secret":"CUSTOMER_CANARY"}\n')
    report = build_report([path])
    assert report['issues']['unsupported_schema_records'] == 1
    assert report['issues']['malformed_records'] == 3
    assert 'CUSTOMER_CANARY' not in json.dumps(report) + render_text(report)


def test_report_cli_does_not_construct_server_or_load_config(tmp_path, monkeypatch, capsys):
    path = tmp_path / 'events'
    path.write_text('')
    monkeypatch.setenv('LDAP_SERVERS_CONFIG', '/never/read/customer-config')
    monkeypatch.setenv('LDAP_MCP_METRICS_ENABLED', 'invalid')
    def forbidden(*args, **kwargs):
        raise AssertionError('report tried to construct server')
    monkeypatch.setattr('ldap_assistant_mcp.main.create_server', forbidden)
    monkeypatch.setattr('ldap_assistant_mcp.main.DirSrvMCP', forbidden)
    import pytest
    with pytest.raises(SystemExit) as exit:
        main(['metrics-report', str(path), '--json'])
    assert exit.value.code == 0
    assert json.loads(capsys.readouterr().out)['data_quality'] == 'empty'
