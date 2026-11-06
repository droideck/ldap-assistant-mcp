"""Optional feedback: caller reports never masquerade as observed evidence."""

from typing import Annotated
from uuid import UUID

from fastmcp import Context
from mcp.types import ToolAnnotations
from pydantic import Field

from .events import Fallback, Reporter, Rework, Usefulness, Verification


def register_metrics_tools(server, collector):
    @server.tool(tags={'metrics'}, annotations=ToolAnnotations(
        readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False))
    def get_metrics_activity(ctx: Context, limit: Annotated[int, Field(ge=1, le=100)] = 20) -> dict:
        """List recent diagnostic call IDs in this session and local collector status.

        Use these IDs for optional feedback. Summaries contain no diagnostic
        content. Only the most recent 256 diagnostic calls remain addressable.
        """
        return collector.activity(ctx, limit)

    @server.tool(tags={'metrics'}, annotations=ToolAnnotations(
        readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False))
    async def record_metrics_feedback(
        ctx: Context,
        call_ids: Annotated[list[UUID], Field(min_length=1, max_length=100)],
        usefulness: Usefulness = 'unknown',
        verification: Verification = 'unknown',
        rework: Rework = 'unknown',
        fallback: Fallback = 'unknown',
        reporter: Reporter = 'unknown',
    ) -> dict:
        """Optionally append content-free feedback about recent calls to local metrics.

        Get call IDs from get_metrics_activity. Reporter is caller-declared,
        never authenticated proof of human review. Use reporter='assistant'
        for an assistant's own assessment; do not claim human confirmation.
        Do not ask engineers to track time or repeat cases for this tool.
        Unspecified assessments remain unknown; conflicting reports are kept.
        No LDAP data is changed. A receipt acknowledges a successful file write,
        not power-loss durability. Identical submissions return the same receipt.
        """
        return await collector.feedback(ctx, call_ids, usefulness=usefulness, verification=verification,
                                        rework=rework, fallback=fallback, reporter=reporter)
