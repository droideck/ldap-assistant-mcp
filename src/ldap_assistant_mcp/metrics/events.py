"""Versioned allowlist schemas: diagnostic content never belongs in an event."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated, Literal, Union
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter

Category = Literal['configuration', 'logs', 'comparison', 'archive_intake', 'evidence_handoff',
                   'other_diagnostics', 'metrics_administration']
Mode = Literal['archive', 'offline', 'local_live', 'remote_live', 'mixed', 'service', 'unknown']
Evidence = Literal['complete', 'partial', 'unavailable', 'unknown']
Outcome = Literal['returned', 'error', 'timeout', 'cancelled']
Usefulness = Literal['useful', 'partly_useful', 'not_useful', 'unknown']
Verification = Literal['passed', 'failed', 'not_checked', 'unknown']
Rework = Literal['needed', 'completed', 'none', 'unknown']
Fallback = Literal['partial', 'full', 'none', 'unknown']
Reporter = Literal['assistant', 'human', 'host', 'unknown']
StopReason = Literal['queue_full', 'file_full', 'open_failed', 'unsafe_file', 'writer_conflict',
                     'write_failed', 'internal_error', 'shutdown_timeout', 'state_full']
ErrorCode = Literal['LAMCP-MODE-001', 'LAMCP-MODE-002', 'LAMCP-CONN-001', 'LAMCP-CONFIG-001',
                    'LAMCP-CONFIG-002', 'LAMCP-PRIVACY-001', 'LAMCP-OVERSIZE-001',
                    'LAMCP-TIMEOUT-001', 'LAMCP-INPUT-001', 'LAMCP-UNEXPECTED-001']
ERROR_CODES = frozenset(ErrorCode.__args__)


class Event(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True)
    schema_version: Literal[1] = 1
    event_id: UUID = Field(default_factory=uuid4)
    run_id: UUID
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    package_version: str = Field(pattern=r'^\d+\.\d+\.\d+(?:[a-zA-Z0-9.+-]*)$')


class RunStarted(Event):
    kind: Literal['run_started'] = 'run_started'


class RunStopped(Event):
    kind: Literal['run_stopped'] = 'run_stopped'
    dropped_events: int = Field(ge=0)
    stop_reason: StopReason | None = None


class CollectionStopped(Event):
    kind: Literal['collection_stopped'] = 'collection_stopped'
    reason: StopReason
    dropped_events: int = Field(ge=0)


class CallStarted(Event):
    kind: Literal['call_started'] = 'call_started'
    session_id: UUID
    call_id: UUID
    tool: str = Field(max_length=100, pattern=r'^[a-z][a-z0-9_]*$')
    category: Category
    mode: Mode
    request_fingerprint: str | None = Field(default=None, pattern=r'^[a-f0-9]{64}$')


class CallFinished(CallStarted):
    kind: Literal['call_finished'] = 'call_finished'
    elapsed_ms: float = Field(ge=0, allow_inf_nan=False)
    outcome: Outcome
    evidence: Evidence = 'unknown'
    error_code: ErrorCode | None = None


class Feedback(Event):
    kind: Literal['feedback'] = 'feedback'
    session_id: UUID
    call_ids: list[UUID] = Field(min_length=1, max_length=100)
    usefulness: Usefulness = 'unknown'
    verification: Verification = 'unknown'
    rework: Rework = 'unknown'
    fallback: Fallback = 'unknown'
    reporter: Reporter = 'unknown'


EventAdapter = TypeAdapter(Annotated[Union[RunStarted, RunStopped, CollectionStopped,
                                         CallStarted, CallFinished, Feedback], Field(discriminator='kind')])
