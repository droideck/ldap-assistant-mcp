"""Per-run and per-session state; only typed allowlisted events reach storage."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import secrets
import time
import weakref
from collections import OrderedDict
from dataclasses import dataclass, field
from uuid import uuid4

from .events import CallFinished, CallStarted, Feedback, RunStarted, RunStopped
from .registry import operating_mode, tool_identity
from .storage import JsonlWriter


@dataclass
class Session:
    id: object = field(default_factory=uuid4)
    key: bytes = field(default_factory=lambda: secrets.token_bytes(32))
    recent: OrderedDict = field(default_factory=OrderedDict)
    feedback: dict = field(default_factory=dict)


class Collector:
    def __init__(self, server, path, max_bytes):
        self.server = server
        self.writer = JsonlWriter(path, max_bytes)
        self.sessions = weakref.WeakKeyDictionary()
        self.run_id = None

    def start(self):
        from ldap_assistant_mcp.core import __version__
        if self.run_id is not None:
            self.writer = JsonlWriter(self.writer._path, self.writer._max_bytes)
        self.run_id = uuid4()
        self.header = {'run_id': self.run_id, 'package_version': __version__}
        self.writer.start()
        self.writer.submit(RunStarted(**self.header))

    def session(self, context):
        # Keep transport session tokens out of both files and returned summaries.
        transport_session = context.session
        if transport_session not in self.sessions:
            if len(self.sessions) >= 1024:
                self.writer.fail('state_full')
                raise ValueError('Metrics session capacity reached')
            self.sessions[transport_session] = Session()
        return self.sessions[transport_session]

    async def begin(self, context, name, arguments):
        if self.run_id is None:
            return None
        session = self.session(context)
        canonical = dict(arguments)
        # FastMCP 2 and 3 expose get_tool; schema defaults exclude injected context.
        try:
            tool = await self.server.get_tool(name)
            for key, schema in tool.parameters.get('properties', {}).items():
                if key not in canonical and 'default' in schema:
                    canonical[key] = schema['default']
        except Exception:
            # Unknown/invalid tool requests still get a call record.
            pass
        fingerprint = hmac.new(session.key, digestmod=hashlib.sha256)
        fingerprint.update(name.encode())
        for chunk in json.JSONEncoder(sort_keys=True, separators=(',', ':'), allow_nan=False).iterencode(canonical):
            fingerprint.update(chunk.encode())
        safe_name, category = tool_identity(name)
        event = CallStarted(**self.header, session_id=session.id, call_id=uuid4(),
                            tool=safe_name, category=category,
                            mode=operating_mode(self.server, name, arguments),
                            request_fingerprint=fingerprint.hexdigest())
        self.writer.submit(event)
        return session, event, time.monotonic()

    def finish(self, call, outcome, evidence='unknown', error_code=None):
        if call is None:
            return
        session, start, began = call
        fields = start.model_dump(exclude={'kind', 'event_id', 'timestamp'})
        event = CallFinished(**fields, elapsed_ms=max(0, (time.monotonic() - began) * 1000),
                             outcome=outcome, evidence=evidence, error_code=error_code)
        self.writer.submit(event)
        # Administration does not displace the diagnostic calls being assessed.
        if event.category != 'metrics_administration':
            session.recent[event.call_id] = event
            while len(session.recent) > 256:
                old, _ = session.recent.popitem(last=False)
                session.feedback = {k: v for k, v in session.feedback.items() if old not in v[0].call_ids}

    def activity(self, context, limit):
        session = self.session(context)
        return {'collector': self.writer.status(), 'session_id': str(session.id),
                'calls': [event.model_dump(mode='json', exclude={'request_fingerprint', 'run_id', 'event_id',
                                                               'schema_version', 'kind', 'package_version'})
                          for event in list(session.recent.values())[-limit:]]}

    async def feedback(self, context, call_ids, **assessments):
        session = self.session(context)
        ids = sorted(set(call_ids), key=str)
        if not ids or any(i not in session.recent for i in ids):
            return {'recorded': False, 'reason': 'unknown_or_expired_call'}
        key = (tuple(ids), tuple(sorted(assessments.items())))
        duplicate = key in session.feedback
        if duplicate:
            event, receipt = session.feedback[key]
        else:
            if len(session.feedback) >= 1024:
                return {'recorded': False, 'reason': 'feedback_capacity'}
            event = Feedback(**self.header, session_id=session.id, call_ids=ids, **assessments)
            receipt = self.writer.submit(event)
            # Retain pending receipts before yielding: concurrent retries and
            # cancellation must never create a second copy of the feedback.
            session.feedback[key] = (event, receipt)
        # Yield to the writer without blocking the event loop. Do not acknowledge
        # a queued record as written. On timeout the eventual outcome is unknown.
        deadline = time.monotonic() + 2
        while not receipt.done.is_set() and time.monotonic() < deadline:
            await asyncio.sleep(0.005)
        if not receipt.done.is_set():
            return {'recorded': None, 'reason': 'write_pending', 'feedback_id': str(event.event_id)}
        if not receipt.written:
            return {'recorded': False, 'reason': 'collection_unavailable'}
        return {'recorded': True, 'feedback_id': str(event.event_id), 'duplicate': duplicate}

    def close(self):
        self.writer.close(lambda: RunStopped(**self.header, dropped_events=self.writer.dropped,
                                             stop_reason=self.writer.reason))
        self.sessions.clear()
