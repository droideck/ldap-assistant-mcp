"""Summarize LDAP completion records without retaining requests or raw log text."""

import math
from dataclasses import asdict, dataclass, field


_RESULT_TYPES = {
    "97": "bind", "101": "search", "103": "other", "105": "other",
    "107": "other", "109": "other", "111": "other", "120": "other",
}
SLOW_SECONDS = 1.0
_REFERENCE_LIMIT = 5  # per result type and category, across all files


def elapsed_seconds(value) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        seconds = float(value)
    except (OverflowError, TypeError, ValueError):
        return None
    return seconds if math.isfinite(seconds) and seconds >= 0 else None


@dataclass
class ResultTiming:
    completed: int = 0
    timed: int = 0
    slow: int = 0
    max_etime: float | None = None
    slow_with_index_note: int = 0
    references: dict = field(default_factory=lambda: {"slow": [], "within_threshold": [], "untimed": []})

    def observe(self, seconds, notes, source, first_line, last_line):
        self.completed += 1
        is_maximum = seconds is not None and (self.max_etime is None or seconds > self.max_etime)
        if seconds is None:
            category = "untimed"
        else:
            self.timed += 1
            if is_maximum:
                self.max_etime = seconds
            if seconds > SLOW_SECONDS:
                self.slow += 1
                self.slow_with_index_note += bool(notes)
                category = "slow"
            else:
                category = "within_threshold"

        refs = self.references[category]
        if len(refs) == _REFERENCE_LIMIT:
            if not is_maximum:
                return
            refs.pop()  # Keep a citation for the reported maximum even when the sample is full.
        refs.append({"source": source, "first_line": first_line, "last_line": last_line,
                     "etime": seconds, "index_notes": notes})


class ResultTimings:
    def __init__(self):
        self.groups = {key: ResultTiming() for key in ("search", "bind", "other", "unknown_tag")}
        self.undated_results = 0

    def observe(self, tag, seconds, in_window_known, notes, source, first_line, last_line):
        if not in_window_known:
            self.undated_results += 1
            return
        group = _RESULT_TYPES.get(str(tag), "unknown_tag") if isinstance(tag, (int, str)) else "unknown_tag"
        self.groups[group].observe(seconds, notes, source, first_line, last_line)

    def report(self):
        results = {key: asdict(value) for key, value in self.groups.items()}
        sources = {}
        for stats in results.values():
            for refs in stats["references"].values():
                for ref in refs:
                    source = ref["source"]
                    key = source.pop("id")
                    sources[key] = source
                    ref["source"] = key
        return {"results": results, "sources": sources, "undated_results": self.undated_results}


def search_finding(search):
    if not search["timed"]:
        return f"No timed search completions ({search['completed']} recorded)."
    return (f"{search['slow']} of {search['timed']} timed searches took longer than "
            f"{SLOW_SECONDS:g} second. Maximum search etime {search['max_etime']} s.")


def render_slow_searches(report):
    """Render the same finding and local references returned to MCP clients."""
    if "error" in report:
        return report["error"]
    lines = [report["finding"], f"{report['server']}  {report['start']} through {report['end']}"]
    for group in ("search", "bind"):
        stats = report["results"][group]
        for category, refs in stats["references"].items():
            for ref in refs:
                source = report["sources"][ref["source"]]
                name = source["file"] or ref["source"]
                span = str(ref["first_line"])
                if ref["last_line"] != ref["first_line"]:
                    span += f"-{ref['last_line']}"
                elapsed = "etime unavailable" if ref["etime"] is None else f"{ref['etime']} s"
                notes = f" notes={','.join(ref['index_notes'])}" if ref["index_notes"] else ""
                lines.append(f"  {group} ({category.replace('_', ' ')})  {name}:{span}  {elapsed}{notes}")
        shown = sum(len(refs) for refs in stats["references"].values())
        if stats["completed"] > shown:
            lines.append(f"  {group} references shown for {shown} of {stats['completed']} results.")
    for key, source in report["sources"].items():
        name = source["file"] or key
        digest = source["sha256"] or "unavailable (incomplete read)"
        lines.append(f"  {name}  uncompressed SHA-256 {digest}")
    if report["gaps"]:
        lines.append("Evidence " + report["evidence_status"] + ". " +
                     ", ".join(f"{key}={n}" for key, n in report["gaps"].items()))
    return "\n".join(lines)
