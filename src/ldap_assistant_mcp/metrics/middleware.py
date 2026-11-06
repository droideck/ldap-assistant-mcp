"""Observe the client-visible tool boundary without changing its behavior."""

import asyncio

from fastmcp.server.middleware import Middleware

from .registry import exception_code, result_outcome


class MetricsMiddleware(Middleware):
    def __init__(self, collector):
        self.collector = collector

    async def on_call_tool(self, context, call_next):
        call = None
        try:
            call = await self.collector.begin(context.fastmcp_context, context.message.name,
                                              context.message.arguments or {})
        except Exception:
            self.collector.writer.fail('internal_error')
        outcome, evidence, code = 'error', 'unknown', None
        try:
            result = await call_next(context)
            try:
                outcome, evidence, code = result_outcome(context.message.name, result)
            except Exception:
                self.collector.writer.fail('internal_error')
            return result
        except asyncio.CancelledError:
            outcome = 'cancelled'
            raise
        except Exception as exc:
            try:
                code = exception_code(exc)
            except Exception:
                self.collector.writer.fail('internal_error')
            outcome = 'timeout' if code == 'LAMCP-TIMEOUT-001' else 'error'
            raise
        finally:
            try:
                self.collector.finish(call, outcome, evidence, code)
            except Exception:
                self.collector.writer.fail('internal_error')
