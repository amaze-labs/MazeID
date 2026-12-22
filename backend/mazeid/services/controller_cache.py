"""The last good answer of a controller read (Omada / UniFi), so a page never waits on it.

A `Snapshot` keeps the value of its last successful fetch. Readers get it at once, even when it is
older than its TTL (a refresh then starts in the background), up to MAX_AGE_S; past that, or before
the first fetch, a reader joins the one in-flight fetch and its caller bounds the wait (the pages
wait at most about a second, then show "—"). A failed fetch keeps the last good value and is not
retried by readers for FAILURE_BACKOFF_S, so a down controller costs a page nothing. The background
refresher (services.controller_refresh) normally keeps every snapshot warm.

Controller payloads can hold Wi-Fi PSKs: nothing from them is ever logged, only what the owner's
`log_failure` prints (status codes and exception type names).
"""

import asyncio
import time
import weakref
from collections.abc import Awaitable, Callable

MAX_AGE_S = 900.0  # a value older than this is not shown (unknown), as if there were none
FAILURE_BACKOFF_S = 60.0  # after a failed fetch, readers do not start another for this long

# Every in-flight fetch, so the app's shutdown can cancel them (main.lifespan).
_inflight: "weakref.WeakSet[asyncio.Task[None]]" = weakref.WeakSet()


async def cancel_inflight() -> None:
    """Cancel the fetches still running in this loop and wait for them (app shutdown)."""
    loop = asyncio.get_running_loop()
    tasks = [t for t in _inflight if not t.done() and t.get_loop() is loop]
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


class Snapshot[T]:
    def __init__(
        self,
        fetch: Callable[[], Awaitable[T]],
        log_failure: Callable[[Exception], None],
        *,
        ttl: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.fetch = fetch  # replaceable (tests inject a transport)
        self._log_failure = log_failure
        self._ttl = ttl
        self._clock = clock
        self._value: T | None = None
        self._at = 0.0  # when the value was fetched (meaningful only with a value)
        self._failed_at: float | None = None  # last failed fetch; None after a success
        self._task: asyncio.Task[None] | None = None

    def value(self) -> T | None:
        """The last good value, unless older than MAX_AGE_S; never fetches."""
        if self._value is None or self._clock() - self._at > MAX_AGE_S:
            return None
        return self._value

    def fresh(self) -> bool:
        return self._value is not None and self._clock() - self._at < self._ttl

    def backing_off(self) -> bool:
        return self._failed_at is not None and self._clock() - self._failed_at < FAILURE_BACKOFF_S

    @property
    def task(self) -> "asyncio.Task[None] | None":
        """The fetch in flight in this loop, if any (tests await it)."""
        task = self._task
        if task is None or task.done() or task.get_loop() is not asyncio.get_running_loop():
            return None
        return task

    def start(self) -> "asyncio.Task[None]":
        """The fetch in flight, or a new one: concurrent callers share a single fetch."""
        task = self.task
        if task is None:
            task = asyncio.get_running_loop().create_task(self._run())
            _inflight.add(task)
            self._task = task
        return task

    async def refresh(self) -> None:
        """Fetch now (or join the fetch in flight). Never raises except on cancellation."""
        await self.start()

    async def get(self) -> T | None:
        """The value now when there is one (stale included; a refresh starts behind it). Else
        None while backing off from a failure, or the result of the fetch in flight: the caller
        bounds this wait, and a fetch it stops waiting for still completes and fills the cache."""
        value = self.value()
        if value is not None:
            if not self.fresh() and not self.backing_off():
                self.start()
            return value
        if self.backing_off():
            return None
        await asyncio.shield(self.start())
        return self.value()

    async def _run(self) -> None:
        try:
            value = await self.fetch()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._failed_at = self._clock()
            self._log_failure(exc)
            return
        self._value, self._at, self._failed_at = value, self._clock(), None
