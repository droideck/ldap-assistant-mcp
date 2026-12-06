"""Cross-cutting middleware for the 389 DS MCP server.

Three middlewares that wrap every tool call:

- LoggingMiddleware: logs tool invocations (name + status only, no args).
- TimeoutMiddleware: enforces per-call time limits with per-tool overrides.
- ResponseSizeMiddleware: truncates oversized responses with a notice.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Dict, Optional

from fastmcp.exceptions import ToolError
from fastmcp.server.middleware import Middleware
from fastmcp.tools import ToolResult

logger = logging.getLogger(__name__)


class LoggingMiddleware(Middleware):
    """Log tool call start / end without leaking arguments or results."""

    async def on_call_tool(self, context, call_next):
        tool_name = context.message.name
        logger.info("tool_call_start tool=%s", tool_name)
        try:
            result = await call_next(context)
            # An error-shaped dict result is a failed call, not a success —
            # logging it status=ok would misreport failures as healthy calls.
            structured = getattr(result, "structured_content", None)
            if isinstance(structured, dict) and "error" in structured:
                code = structured.get("error_code", "")
                logger.warning(
                    "tool_call_end tool=%s status=error_result%s",
                    tool_name,
                    f" error_code={code}" if code else "",
                )
            else:
                logger.info("tool_call_end tool=%s status=ok", tool_name)
            return result
        except Exception as exc:
            logger.error(
                "tool_call_error tool=%s error_type=%s",
                tool_name,
                type(exc).__name__,
            )
            raise


class TimeoutMiddleware(Middleware):
    """Enforce a per-tool-call timeout for cooperative (async) work.

    Supports per-tool overrides via the ``tool_timeouts`` dict, which
    maps tool names to their custom timeout in seconds.  Any override
    is still capped at ``max_timeout``.

    On timeout the wrapped task is cancelled.  A brief grace period
    (``cleanup_grace``) is given for the task to handle
    ``CancelledError`` and release resources (e.g. close LDAP
    connections, remove temp files) before the error is raised to the
    caller.

    Limitation: FastMCP runs *synchronous* tool functions inline on the
    event loop, so this middleware can neither cancel nor even observe a
    timeout while a blocking sync call is running — the timer only fires
    once the event loop regains control.  Blocking I/O must enforce its
    own deadline; LDAP connections do this via the network/operation
    timeouts set in ``connection.connect()`` (``LDAP_CONNECT_TIMEOUT``).
    """

    def __init__(
        self,
        default_timeout: float = 30.0,
        max_timeout: float = 120.0,
        tool_timeouts: Optional[Dict[str, float]] = None,
        cleanup_grace: float = 5.0,
    ):
        self.default_timeout = default_timeout
        self.max_timeout = max_timeout
        self.tool_timeouts: Dict[str, float] = tool_timeouts or {}
        self.cleanup_grace = cleanup_grace

    async def on_call_tool(self, context, call_next):
        tool_name = context.message.name
        requested = self.tool_timeouts.get(tool_name, self.default_timeout)
        timeout = min(requested, self.max_timeout)

        task = asyncio.ensure_future(call_next(context))
        try:
            return await asyncio.wait_for(
                asyncio.shield(task), timeout=timeout,
            )
        except asyncio.TimeoutError:
            logger.error("tool_timeout tool=%s timeout=%.1f", tool_name, timeout)
            task.cancel()
            cleaned_up = True
            try:
                await asyncio.wait_for(task, timeout=self.cleanup_grace)
            except asyncio.CancelledError:
                pass
            except asyncio.TimeoutError:
                cleaned_up = False
            # Cancellation truth: sync tools run in a worker thread that
            # asyncio cannot interrupt, so the work may still be running.
            continuation = (
                "The worker was cancelled and cleaned up."
                if cleaned_up
                else (
                    "The server-side worker did not stop within the grace "
                    "period and may still be running; its result is discarded."
                )
            )
            raise ToolError(
                f"Operation timed out after {timeout}s. {continuation} "
                "Narrow the query (smaller limit, tighter filter, single "
                "server) before retrying. [LAMCP-TIMEOUT-001]"
            )


class SourceAttributionMiddleware(Middleware):
    """Attach configured aliases to diagnostic observations after privacy filtering."""

    def __init__(self, server):
        self.server = server

    async def on_call_tool(self, context, call_next):
        from ldap_assistant_mcp.dirsrv_mcp.tools.capabilities import server_mode

        result = await call_next(context)
        data = result.structured_content
        if not isinstance(data, dict) or data.get("type") == "slow_search_report":
            return result

        names = data.get("selected_servers")
        if names is None and "servers_checked" in data and "servers_failed" in data:
            names = [*data["servers_checked"], *data["servers_failed"]]
        if names is None:
            names = [data.get(key) for key in ("server", "server1", "server2")]
        sources = {}
        for name in names:
            if isinstance(name, str) and name in self.server.server_configs:
                config = self.server.server_configs[name]
                sources[name] = {"mode": server_mode(config), **config.investigation_metadata()}
        if not sources:
            return result

        data = {**data, "source_inventory": sources}
        for index, finding in enumerate(data.get("findings", [])):
            if not isinstance(finding, dict):
                continue
            name = finding.get("server")
            finding["source_names"] = [name] if name in sources else list(sources)
            # JSON Pointers resolve within this already sanitized response.
            # Failed probes describe an evidence gap and have no sample to cite.
            ref = None
            metadata = finding.get("metadata") or {}
            suffix = metadata.get("suffix")
            if "evidence_ref" in finding:
                if name is None and suffix in data.get("suffixes", {}):
                    failed = data["suffixes"][suffix].get("failed_servers", [])
                    finding["source_names"] = [alias for alias in sources if alias in failed]
                continue
            if "error" in data or name in data.get("servers_failed", []):
                finding["evidence_ref"] = None
                continue
            if name in data.get("detailed_metrics", {}):
                token = name.replace("~", "~0").replace("/", "~1")
                ref = f"/detailed_metrics/{token}"
            elif name is None and suffix is not None and suffix in data.get("suffixes", {}):
                roles = data["suffixes"][suffix]
                finding["source_names"] = [
                    alias for alias in sources
                    if any(alias in roles.get(role, []) for role in ("suppliers", "hubs", "consumers"))
                ]
                token = suffix.replace("~", "~0").replace("/", "~1")
                ref = f"/suffixes/{token}"
            elif metadata:
                ref = f"/findings/{index}/metadata"
            finding["evidence_ref"] = ref
        if data.get("type") == "index_list" and "backends" in data:
            data["evidence_refs"] = ["/backends"]
        if "differences" in data:
            data["evidence_refs"] = [
                "/" + key for key in ("differences", "only_in_server1", "only_in_server2",
                                      "only_on_server1", "only_on_server2", "matching_count")
                if key in data
            ]
        return ToolResult(structured_content=data, meta=result.meta, is_error=result.is_error)


class ResponseSizeMiddleware(Middleware):
    """Guard against oversized tool responses that could overload LLM context."""

    def __init__(self, max_chars: int = 100_000):
        self.max_chars = max_chars

    async def on_call_tool(self, context, call_next):
        result = await call_next(context)
        return self._guard(result)

    def _guard(self, result: Any) -> Any:
        """Guard both response channels against oversized payloads.

        Text content blocks over the limit are truncated with a notice.
        Oversized ``structured_content`` — the channel modern MCP clients
        actually read — cannot be partially truncated without producing
        invalid JSON, so it is replaced with a small valid error payload.
        """
        result = self._guard_text(result)
        return self._guard_structured(result)

    def _guard_text(self, result: Any) -> Any:
        """Truncate text content blocks that exceed the character limit.

        Rebuilds content items instead of mutating in-place, since MCP SDK
        content objects may be frozen Pydantic models.
        """
        if not hasattr(result, "content") or not isinstance(result.content, list):
            return result

        new_content = []
        changed = False
        for item in result.content:
            if hasattr(item, "text") and isinstance(item.text, str) and len(item.text) > self.max_chars:
                truncated_text = (
                    item.text[: self.max_chars]
                    + f"\n\n[TRUNCATED — response exceeded {self.max_chars} characters]"
                )
                try:
                    new_content.append(item.model_copy(update={"text": truncated_text}))
                except (AttributeError, TypeError):
                    item.text = truncated_text
                    new_content.append(item)
                changed = True
            else:
                new_content.append(item)

        if changed:
            try:
                result = result.model_copy(update={"content": new_content})
            except (AttributeError, TypeError):
                result.content = new_content
        return result

    def _guard_structured(self, result: Any) -> Any:
        """Fail oversized structured content as a real MCP error.

        Structured results are JSON, so cutting them mid-stream would hand
        clients an unparseable blob. Discarding the evidence while
        reporting the call as successful (the previous behavior) made the
        loss invisible — an oversized result is now a proper tool error
        (``isError=true``) telling the model how to recover.
        """
        structured = getattr(result, "structured_content", None)
        if structured is None:
            return result

        try:
            serialized_size = len(json.dumps(structured, default=str))
        except (TypeError, ValueError):
            return result
        if serialized_size <= self.max_chars:
            return result

        logger.error(
            "structured_content_oversize size=%d limit=%d",
            serialized_size,
            self.max_chars,
        )
        raise ToolError(
            f"Response too large: structured result was {serialized_size} "
            f"characters (limit {self.max_chars}). No partial data was "
            "returned. Narrow the query — use a smaller 'limit', a more "
            "specific filter or section, or target a single server — and "
            "retry. [LAMCP-OVERSIZE-001]"
        )
