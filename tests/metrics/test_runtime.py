import asyncio
import json
import threading
from uuid import uuid4

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from ldap_assistant_mcp.config.loader import ServerListConfig
from ldap_assistant_mcp.core import LDAPServerConfig, MCPSettings
from ldap_assistant_mcp.dirsrv_mcp.server import DirSrvMCP
from ldap_assistant_mcp.metrics.reporting import build_report

CANARY = 'CUSTOMER_SECRET_uid=private,dc=leak.example_/private/customer/archive'


def make_server(tmp_path, **kwargs):
    settings = MCPSettings(metrics_enabled=True, metrics_file=str(tmp_path / 'metrics.jsonl'), **kwargs)
    server = DirSrvMCP(servers=[LDAPServerConfig(name='test', hostname='localhost')],
                       include_env_fallback=False, settings=settings)

    @server.tool
    async def diagnostic(value: str = 'default', delay: float = 0, outcome: str = 'returned') -> dict:
        await asyncio.sleep(delay)
        if outcome == 'exception':
            raise ToolError(CANARY)
        if outcome == 'error':
            return {'error': CANARY, 'error_code': 'LAMCP-MODE-001'}
        if outcome == 'oversize':
            return {'value': 'x' * 200_000}
        return {'value': value, 'evidence_status': outcome if outcome in ('partial', 'unavailable') else 'complete'}

    return server


def events(tmp_path):
    return [json.loads(line) for line in (tmp_path / 'metrics.jsonl').read_text().splitlines() if line.strip()]


async def activity(client, **kwargs):
    return (await client.call_tool('get_metrics_activity', kwargs)).data


async def test_disabled_is_inert(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError('disabled metrics created a resource')
    monkeypatch.setattr('ldap_assistant_mcp.metrics.collector.Collector', forbidden)
    server = DirSrvMCP(servers=[LDAPServerConfig(name='test', hostname='localhost')], include_env_fallback=False,
                       settings=MCPSettings(metrics_file=str(tmp_path / 'unused')))
    async with Client(server) as client:
        assert not {'get_metrics_activity', 'record_metrics_feedback'} & {t.name for t in await client.list_tools()}
        assert (await client.call_tool('service_liveness', {})).data['status'] == 'alive'
    assert server._metrics_collector is None
    assert not list(tmp_path.iterdir())


def test_settings_precedence_and_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setenv('LDAP_MCP_METRICS_ENABLED', 'true')
    monkeypatch.setenv('LDAP_MCP_METRICS_FILE', str(tmp_path / 'env'))
    monkeypatch.setenv('LDAP_MCP_METRICS_MAX_BYTES', '12345')
    assert MCPSettings.from_env().metrics_enabled
    config = ServerListConfig.from_dict({'servers': [], 'settings': {'metrics_enabled': False,
                                                    'metrics_file': str(tmp_path / 'json')}})
    assert config.settings.metrics_enabled is False
    assert config.settings.metrics_file.endswith('/json')
    assert config.settings.metrics_max_bytes == 12345
    assert ServerListConfig.from_dict(config.to_dict()).settings == config.settings
    monkeypatch.delenv('LDAP_MCP_METRICS_FILE')
    assert ServerListConfig.from_dict({'settings': {'metrics_file': str(tmp_path / 'json')}}).settings.metrics_enabled
    with pytest.raises(ValueError, match='metrics_file is required'):
        MCPSettings.from_env()


@pytest.mark.parametrize('key,value', [('metrics_enabled', CANARY), ('metrics_file', 5),
                                      ('metrics_max_bytes', 0), ('metrics_max_bytes', True),
                                      ('metrics_max_bytes', '1.5')])
def test_invalid_settings_are_sanitized(key, value):
    with pytest.raises(ValueError) as exc:
        ServerListConfig.from_dict({'settings': {key: value}})
    assert CANARY not in str(exc.value)


@pytest.mark.parametrize('debug', [False, True])
@pytest.mark.parametrize('exposed', [False, True])
async def test_observed_outcomes_privacy_and_unchanged_results(tmp_path, debug, exposed):
    server = make_server(tmp_path, debug=debug, expose_sensitive_data=exposed, tool_timeout=.2, max_tool_timeout=.5)
    async with Client(server) as client:
        result = await client.call_tool('diagnostic', {'value': CANARY})
        assert result.data == {'value': CANARY, 'evidence_status': 'complete'}
        for outcome in ('partial', 'unavailable', 'error', 'exception', 'oversize'):
            await client.call_tool_mcp('diagnostic', {'value': CANARY, 'outcome': outcome})
        await client.call_tool_mcp('diagnostic', {'delay': .4})
        safe = await activity(client)
        assert CANARY not in json.dumps(safe)
        assert len(safe['calls']) == 7
    data = events(tmp_path)
    assert CANARY not in json.dumps(data)
    finished = [e for e in data if e['kind'] == 'call_finished' and e['tool'] == 'other']
    assert [e['outcome'] for e in finished] == ['returned', 'returned', 'returned', 'error', 'error', 'error', 'timeout']
    assert [e['evidence'] for e in finished[:3]] == ['complete', 'partial', 'unavailable']
    assert data[-1]['kind'] == 'run_stopped'
    assert (tmp_path / 'metrics.jsonl').stat().st_mode & 0o777 == 0o600


async def test_defaults_repeats_and_concurrent_sessions(tmp_path):
    server = make_server(tmp_path)
    async with Client(server) as one, Client(server) as two:
        await asyncio.gather(one.call_tool('diagnostic', {}), two.call_tool('diagnostic', {}))
        await one.call_tool('diagnostic', {'value': 'default', 'delay': 0, 'outcome': 'returned'})
        a, b = await activity(one), await activity(two)
        assert a['session_id'] != b['session_id']
        assert len(a['calls']) == 2 and len(b['calls']) == 1
    report = build_report([tmp_path / 'metrics.jsonl'])
    assert report['diagnostics']['attempts'] == 3
    assert report['diagnostics']['repeated_requests'] == 1
    assert report['data_quality'] == 'no_detected_gaps'


async def test_feedback_receipts_conflicts_annotations_and_isolation(tmp_path):
    server = make_server(tmp_path)
    async with Client(server) as one, Client(server) as two:
        tools = {t.name: t for t in await one.list_tools()}
        assert tools['record_metrics_feedback'].annotations.readOnlyHint is False
        assert tools['get_metrics_activity'].annotations.readOnlyHint is True
        await one.call_tool('diagnostic', {})
        call_id = (await activity(one))['calls'][0]['call_id']
        args = {'call_ids': [call_id], 'usefulness': 'useful', 'reporter': 'assistant'}
        a, b = await asyncio.gather(one.call_tool('record_metrics_feedback', args),
                                    one.call_tool('record_metrics_feedback', args))
        assert a.data['recorded'] is True and b.data['recorded'] is True
        assert a.data['feedback_id'] == b.data['feedback_id']
        denied = await two.call_tool('record_metrics_feedback', args)
        assert denied.data == {'recorded': False, 'reason': 'unknown_or_expired_call'}
        await one.call_tool('record_metrics_feedback', {**args, 'usefulness': 'not_useful', 'reporter': 'human'})
        bad = await one.call_tool_mcp('record_metrics_feedback', {**args, 'reporter': CANARY})
        assert bad.isError
        unknown = await one.call_tool('record_metrics_feedback', {'call_ids': [str(uuid4())]})
        assert unknown.data['recorded'] is False
    report = build_report([tmp_path / 'metrics.jsonl'])
    assert report['feedback']['records'] == 2
    assert report['feedback']['calls_with_feedback'] == 1
    assert report['feedback']['conflicting_calls_by_assessment']['usefulness'] == 1
    assert CANARY not in (tmp_path / 'metrics.jsonl').read_text()


async def test_bounded_recent_calls_and_feedback_refs(tmp_path):
    server = make_server(tmp_path)
    async with Client(server) as client:
        await client.call_tool('diagnostic', {})
        first = (await activity(client))['calls'][0]['call_id']
        for _ in range(256):
            await client.call_tool('diagnostic', {})
        assert len((await activity(client, limit=100))['calls']) == 100
        assert len(next(iter(server._metrics_collector.sessions.values())).recent) == 256
        bad = await client.call_tool('record_metrics_feedback', {'call_ids': [first]})
        assert bad.data['reason'] == 'unknown_or_expired_call'
        assert (await client.call_tool_mcp('get_metrics_activity', {'limit': 101})).isError


async def test_cancellation_is_recorded(tmp_path):
    server = make_server(tmp_path)
    entered = asyncio.Event()

    @server.tool
    async def cancellable() -> dict:
        entered.set()
        await asyncio.sleep(30)
        return {}

    async with Client(server) as client:
        task = asyncio.create_task(client.call_tool('cancellable', {}))
        await entered.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        for _ in range(100):
            await asyncio.sleep(.005)
            if any(e.outcome == 'cancelled' for s in server._metrics_collector.sessions.values() for e in s.recent.values()):
                break
    assert any(e.get('outcome') == 'cancelled' for e in events(tmp_path))


@pytest.mark.parametrize('failure', ['open', 'write', 'cap'])
async def test_storage_failure_keeps_diagnostics_usable(tmp_path, monkeypatch, caplog, failure):
    server = make_server(tmp_path, metrics_max_bytes=1 if failure == 'cap' else 50 * 1024 * 1024)
    if failure == 'open':
        def bad_open(*args, **kwargs):
            raise PermissionError(CANARY)
        monkeypatch.setattr('ldap_assistant_mcp.metrics.storage.os.open', bad_open)
    elif failure == 'write':
        def bad_write(*args, **kwargs):
            raise OSError(CANARY)
        monkeypatch.setattr('ldap_assistant_mcp.metrics.storage.JsonlWriter._write', bad_write)
    async with Client(server) as client:
        assert (await client.call_tool('diagnostic', {})).data['value'] == 'default'
        for _ in range(100):
            status = await activity(client)
            if status['collector']['state'] == 'degraded':
                break
            await asyncio.sleep(.005)
        assert status['collector']['state'] == 'degraded'
        call_id = status['calls'][0]['call_id']
        receipt = (await client.call_tool('record_metrics_feedback', {'call_ids': [call_id]})).data
        assert receipt['recorded'] is False
    assert CANARY not in '\n'.join(r.getMessage() for r in caplog.records if '.metrics.' in r.name)
    assert not any(t.name == 'ldap-metrics-writer' and t.is_alive() for t in threading.enumerate())


async def test_repeated_lifespans_append_runs(tmp_path):
    server = make_server(tmp_path)
    for _ in range(2):
        async with Client(server) as client:
            await client.call_tool('diagnostic', {})
    report = build_report([tmp_path / 'metrics.jsonl'])
    assert report['data_quality'] == 'no_detected_gaps'
    assert report['diagnostics']['attempts'] == 2
    assert report['diagnostics']['repeated_requests'] == 0


async def test_registry_covers_all_builtin_tools(tmp_path):
    from ldap_assistant_mcp.metrics.registry import KNOWN_TOOLS
    server = make_server(tmp_path)
    async with Client(server) as client:
        assert {t.name for t in await client.list_tools()} - {'diagnostic'} <= KNOWN_TOOLS


@pytest.mark.parametrize('name,data,expected', [
    ('analyze_access_log', {'unreadable_files': 1}, 'partial'),
    ('analyze_error_log', {'decompression_truncated': 1}, 'partial'),
    ('get_replication_topology', {'suffixes': {'PRIVATE': {'analysis_status': 'unknown'}}}, 'partial'),
    ('first_look', {'evidence_status': 'complete', 'evidence_gaps': ['PRIVATE']}, 'partial'),
    ('run_healthcheck', {'evidence_status': 'unavailable', 'discovery_errors': ['PRIVATE']}, 'unavailable'),
    ('get_server_configuration', {'config': {'error': 'a configuration attribute'}}, 'unknown'),
])
def test_explicit_evidence_adapters(name, data, expected):
    from types import SimpleNamespace
    from ldap_assistant_mcp.metrics.registry import result_outcome
    outcome, evidence, code = result_outcome(name, SimpleNamespace(structured_content=data))
    assert outcome == 'returned' and evidence == expected and code is None


async def test_real_archive_mode_and_content_free_metrics(tmp_path):
    source = tmp_path / 'archive'
    source.mkdir()
    (source / 'dse.ldif').write_text('dn: cn=config\ncn: config\nnsslapd-port: 389\n\n')
    server = DirSrvMCP(servers=[LDAPServerConfig(name='private-server-label', hostname='archive',
                       is_archive=True, config_path=str(source))], include_env_fallback=False,
                       settings=MCPSettings(metrics_enabled=True, metrics_file=str(tmp_path / 'metrics.jsonl')))
    async with Client(server) as client:
        result = await client.call_tool('get_server_configuration', {})
        assert 'error' not in result.data
    data = events(tmp_path)
    call = next(e for e in data if e['kind'] == 'call_finished')
    assert call['category'] == 'configuration' and call['mode'] == 'archive'
    assert 'private-server-label' not in json.dumps(data)
    assert str(source) not in json.dumps(data)


async def test_stdio_collection_and_report(tmp_path):
    import os
    import sys
    from fastmcp.client.transports import StdioTransport
    config = tmp_path / 'config.json'
    destination = tmp_path / 'metrics.jsonl'
    config.write_text(json.dumps({'servers': [{'name': 'test', 'hostname': 'localhost'}],
                                 'settings': {'metrics_enabled': True, 'metrics_file': str(destination)}}))
    env = {k: v for k, v in os.environ.items() if not k.startswith('LDAP_')}
    env['LDAP_SERVERS_CONFIG'] = str(config)
    transport = StdioTransport(command=sys.executable, args=['-m', 'ldap_assistant_mcp.main'], env=env)
    async with Client(transport) as client:
        assert (await client.call_tool('service_liveness', {})).data['status'] == 'alive'
        call_id = (await activity(client))['calls'][0]['call_id']
        receipt = await client.call_tool('record_metrics_feedback', {'call_ids': [call_id], 'reporter': 'host'})
        assert receipt.data['recorded']
    report = build_report([destination])
    assert report['diagnostics']['attempts'] == 1
    assert report['feedback']['records'] == 1
    assert report['diagnostics']['outcomes'] == {'returned': 1}
