"""Run a whole unit of work again when the server rolled it back."""

from __future__ import annotations

import asyncio
import contextvars
import random
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import TypeVar

from .sqlstate import is_retryable

T = TypeVar("T")

attempt_var: contextvars.ContextVar[int] = contextvars.ContextVar("codefly_postgres_attempt", default=1)


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int  # the most times the operation runs; at least 1
    # The longest wait before the second attempt; it doubles for each attempt
    # after, up to max_delay, and the wait is a random time up to that.
    base_delay: float = 0.010
    max_delay: float = 1.0
    # Which failures run again. The default is serialization failures and
    # deadlocks, which the server has rolled back.
    retryable: Callable[[BaseException], bool] = is_retryable


async def retry(policy: RetryPolicy, op: Callable[[], Awaitable[T]]) -> T:
    """Run op, and run it again while it fails with an error the policy
    retries. op is the whole unit of work, a call to ``store.write``, so each
    attempt binds and begins a new transaction and runs the callback from its
    first statement::

        await retry(RetryPolicy(max_attempts=3), lambda: store.write(transfer))

    What op does outside the database happens once per attempt: it must send no
    message and call no service. Do not call retry inside a transaction's
    callback: one statement of an aborted transaction cannot be retried alone.
    """
    if policy.max_attempts < 1 or policy.base_delay < 0 or policy.max_delay < 0:
        raise ValueError("a retry policy requires at least one attempt and no negative delay")
    ceiling = policy.base_delay
    attempt = 1
    while True:
        token = attempt_var.set(attempt)
        try:
            return await op()
        except Exception as err:
            if attempt >= policy.max_attempts or not policy.retryable(err):
                raise
        finally:
            attempt_var.reset(token)
        ceiling = min(ceiling, policy.max_delay)
        await asyncio.sleep(random.uniform(0, ceiling))
        ceiling *= 2
        attempt += 1
