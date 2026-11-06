"""Offline summaries of observed calls and separately attributed feedback."""

from __future__ import annotations

import json
import math
from collections import Counter, defaultdict
from datetime import timezone

from pydantic import ValidationError

from .events import CallFinished, CallStarted, EventAdapter, Feedback
from .registry import KNOWN_TOOLS

_MAX_LINE = 64 * 1024
_ASSESSMENTS = ('usefulness', 'verification', 'rework', 'fallback')


def _distribution(values):
    values = sorted(values)
    if not values:
        return {'count': 0, 'total_ms': 0, 'median_ms': None, 'p95_ms': None, 'max_ms': None}
    n = len(values)
    median = (values[(n - 1) // 2] + values[n // 2]) / 2
    return {'count': n, 'total_ms': round(sum(values), 3), 'median_ms': round(median, 3),
            'p95_ms': round(values[math.ceil(n * .95) - 1], 3), 'max_ms': round(values[-1], 3)}


def build_report(paths):
    issues = Counter()
    events = {}
    poisoned = set()
    for path in paths:
        try:
            with open(path, 'rb') as stream:
                while line := stream.readline(_MAX_LINE + 1):
                    if len(line) > _MAX_LINE:
                        issues['malformed_records'] += 1
                        while line and not line.endswith(b'\n'):
                            line = stream.readline(_MAX_LINE + 1)
                        continue
                    if not line.strip():
                        continue
                    try:
                        raw = json.loads(line)
                        if not isinstance(raw, dict):
                            raise ValueError()
                        if raw.get('schema_version') != 1:
                            issues['unsupported_schema_records'] += 1
                            continue
                        event = EventAdapter.validate_python(raw)
                        if event.timestamp.tzinfo is None:
                            raise ValueError()
                        if isinstance(event, (CallStarted, CallFinished)) and event.tool not in KNOWN_TOOLS:
                            raise ValueError()
                    except (ValueError, TypeError, ValidationError, RecursionError):
                        issues['malformed_records'] += 1
                        continue
                    if event.event_id in poisoned:
                        continue
                    if event.event_id in events:
                        if events[event.event_id] == event:
                            issues['duplicate_events'] += 1
                        else:
                            events.pop(event.event_id)
                            poisoned.add(event.event_id)
                            issues['conflicting_event_ids'] += 1
                    else:
                        events[event.event_id] = event
        except OSError:
            issues['unreadable_files'] += 1

    starts, finishes = {}, {}
    run_starts, run_stops, runs = set(), {}, set()
    feedback = []
    for event in events.values():
        runs.add(event.run_id)
        if event.kind == 'run_started':
            run_starts.add(event.run_id)
        elif event.kind == 'run_stopped':
            run_stops[event.run_id] = event
        elif event.kind == 'collection_stopped':
            issues['collection_stopped_records'] += 1
        elif isinstance(event, CallFinished):
            if event.call_id in finishes:
                issues['duplicate_call_finishes'] += 1
            finishes[event.call_id] = event
        elif isinstance(event, CallStarted):
            if event.call_id in starts:
                issues['duplicate_call_starts'] += 1
            starts[event.call_id] = event
        elif isinstance(event, Feedback):
            feedback.append(event)

    issues['runs_missing_start'] = len(runs - run_starts)
    issues['runs_missing_stop'] = len(runs - run_stops.keys())
    issues['degraded_runs'] = sum(bool(e.stop_reason or e.dropped_events) for e in run_stops.values())
    issues['reported_dropped_events'] = sum(e.dropped_events for e in run_stops.values())
    issues['unfinished_calls'] = len(starts.keys() - finishes.keys())
    issues['finishes_without_start'] = len(finishes.keys() - starts.keys())

    calls = starts | finishes
    groups = {name: defaultdict(list) for name in ('day', 'version', 'session', 'tool', 'category', 'mode')}
    for call in calls.values():
        keys = {'day': call.timestamp.astimezone(timezone.utc).date().isoformat(),
                'version': call.package_version, 'session': str(call.session_id),
                'tool': call.tool, 'category': call.category, 'mode': call.mode}
        for dimension, key in keys.items():
            groups[dimension][key].append(call)

    def summarize(items):
        terminal = [c for c in items if isinstance(c, CallFinished)]
        fingerprints = Counter((c.session_id, c.request_fingerprint) for c in items if c.request_fingerprint)
        return {'attempts': len(items), 'finished': len(terminal), 'unfinished': len(items) - len(terminal),
                'outcomes': dict(sorted(Counter(c.outcome for c in terminal).items())),
                'evidence': dict(sorted(Counter(c.evidence for c in terminal).items())),
                'repeated_requests': sum(n - 1 for n in fingerprints.values()),
                'runtime': _distribution([c.elapsed_ms for c in terminal])}

    diagnostic = {i: c for i, c in calls.items() if c.category != 'metrics_administration'}
    covered = set()
    assessments = defaultdict(lambda: defaultdict(set))
    reports_by_source = defaultdict(lambda: {key: Counter() for key in _ASSESSMENTS})
    valid_feedback = 0
    for event in feedback:
        if any(i not in diagnostic or diagnostic[i].session_id != event.session_id or
               diagnostic[i].run_id != event.run_id for i in event.call_ids):
            issues['unresolved_feedback_records'] += 1
            continue
        valid_feedback += 1
        covered.update(event.call_ids)
        for key in _ASSESSMENTS:
            value = getattr(event, key)
            reports_by_source[event.reporter][key][value] += 1
            for call_id in event.call_ids:
                if value != 'unknown':
                    assessments[call_id][key].add(value)
    conflicts = {key: sum(len(values[key]) > 1 for values in assessments.values()) for key in _ASSESSMENTS}
    times = [e.timestamp.astimezone(timezone.utc) for e in events.values()]
    material_issues = {k: v for k, v in issues.items() if v and k != 'duplicate_events'}
    return {
        'report_version': 1, 'input_files': len(paths), 'unique_events': len(events),
        'period': {'first': min(times).isoformat() if times else None,
                   'last': max(times).isoformat() if times else None},
        'data_quality': 'incomplete' if material_issues else 'empty' if not events else 'no_detected_gaps',
        'issues': dict(sorted(issues.items())),
        'diagnostics': summarize(list(diagnostic.values())),
        'administration': summarize([c for c in calls.values() if c.category == 'metrics_administration']),
        'groups': {dimension: {key: summarize(items) for key, items in sorted(values.items())}
                   for dimension, values in groups.items()},
        'feedback': {'records': valid_feedback, 'calls_with_feedback': len(covered),
                     'calls_without_feedback': len(diagnostic) - len(covered),
                     'conflicting_calls_by_assessment': conflicts,
                     'by_declared_reporter': {source: {key: dict(sorted(counts.items())) for key, counts in values.items()}
                                              for source, values in sorted(reports_by_source.items())}},
        'interpretation': [
            'Runtime is tool elapsed time, not engineer effort or time saved.',
            'Repeated requests may be useful observations; calls are not completed toil tasks.',
            'Feedback and reporter identity are caller-declared; missing feedback remains unknown.',
            'Session counts do not identify people, investigations, or cross-session repeats.',
            'No detected gaps does not establish complete collection outside the supplied files.',
        ],
    }


def render_text(report):
    lines = ['LDAP Assistant local metrics', f"Data quality: {report['data_quality']}",
             f"Period (UTC): {report['period']['first']} to {report['period']['last']}"]
    for name in ('diagnostics', 'administration'):
        item = report[name]
        lines.append(f"{name}: {item['attempts']} attempts, {item['finished']} finished, "
                     f"{item['unfinished']} unfinished, {item['repeated_requests']} repeated requests")
        lines.append('  Outcomes: ' + json.dumps(item['outcomes'], sort_keys=True))
        lines.append('  Evidence: ' + json.dumps(item['evidence'], sort_keys=True))
        lines.append('  Runtime: ' + json.dumps(item['runtime'], sort_keys=True))
    lines.append('Feedback: ' + json.dumps(report['feedback'], sort_keys=True))
    lines.append('Issues: ' + json.dumps(report['issues'], sort_keys=True))
    for dimension, groups in report['groups'].items():
        lines.append(f'By {dimension}:')
        for key, summary in groups.items():
            lines.append(f'  {key}: ' + json.dumps(summary, sort_keys=True))
    lines.extend(report['interpretation'])
    return '\n'.join(lines)
