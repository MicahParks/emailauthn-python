from __future__ import annotations

import asyncio
import random
import time
from typing import TYPE_CHECKING, TypeVar

from connectrpc.code import Code
from connectrpc.errors import ConnectError

from emailauthn._errors import reason_of
from emailauthn.google.rpc.error_details_pb import RetryInfo
from emailauthn.v1.error_reason_pb import ErrorReason

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from connectrpc.request import RequestContext

DEFAULT_MAX_RETRIES = 2
DEFAULT_MAX_RETRY_DELAY_MS = 2000

_MAX_JITTER_MS = 100

REQ = TypeVar("REQ")
RES = TypeVar("RES")


class _RetryRateLimited:
    def __init__(self, max_retries: int, max_retry_delay_ms: float) -> None:
        self._max_retries = max_retries
        self._max_retry_delay_ms = max_retry_delay_ms

    def intercept_unary_sync(
        self,
        call_next: Callable[[REQ, RequestContext], RES],
        request: REQ,
        ctx: RequestContext,
        /,
    ) -> RES:
        retries = 0
        while True:
            try:
                return call_next(request, ctx)
            except ConnectError as error:
                wait = self._wait_seconds(error, retries, ctx)
                if wait is None:
                    raise
                time.sleep(wait)
                retries += 1

    async def intercept_unary(
        self,
        call_next: Callable[[REQ, RequestContext], Awaitable[RES]],
        request: REQ,
        ctx: RequestContext,
        /,
    ) -> RES:
        retries = 0
        while True:
            try:
                return await call_next(request, ctx)
            except ConnectError as error:
                wait = self._wait_seconds(error, retries, ctx)
                if wait is None:
                    raise
                await asyncio.sleep(wait)
                retries += 1

    def _wait_seconds(self, error: ConnectError, retries: int, ctx: RequestContext) -> float | None:
        if retries >= self._max_retries:
            return None
        delay = rate_limit_delay_ms(error, self._max_retry_delay_ms)
        if delay is None:
            return None
        wait = delay + random.uniform(0, _MAX_JITTER_MS)
        remaining = ctx.timeout_ms
        if remaining is not None and remaining <= wait:
            return None
        return wait / 1000


def rate_limit_delay_ms(error: ConnectError, max_retry_delay_ms: float) -> float | None:
    if error.code != Code.RESOURCE_EXHAUSTED:
        return None
    if reason_of(error) is not ErrorReason.RATE_LIMITED:
        return None
    for detail in error.details:
        retry = detail.value(RetryInfo)
        if retry is not None and retry.retry_delay is not None:
            delay = max(retry.retry_delay.seconds * 1000 + retry.retry_delay.nanos / 1e6, 0)
            return delay if delay <= max_retry_delay_ms else None
    return None
