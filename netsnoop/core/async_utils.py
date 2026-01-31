from __future__ import annotations

import asyncio
from contextlib import suppress
from typing import Any, Awaitable, Coroutine, Iterable, List, Optional, TypeVar

T = TypeVar("T")


async def async_timeout(coro: Awaitable[T], timeout: float) -> T:
    return await asyncio.wait_for(coro, timeout=timeout)


async def gather_with_concurrency(limit: int, coroutines: Iterable[Awaitable[T]]) -> List[T]:
    semaphore = asyncio.Semaphore(limit)

    async def _runner(coro: Awaitable[T]) -> T:
        async with semaphore:
            return await coro

    return await asyncio.gather(*(_runner(coro) for coro in coroutines))


def run_async(coro: Coroutine[Any, Any, object]) -> Optional[object]:
    try:
        return asyncio.run(coro)
    except KeyboardInterrupt:
        loop = asyncio.get_event_loop()
        with suppress(RuntimeError):
            tasks = [task for task in asyncio.all_tasks(loop) if not task.done()]
            for task in tasks:
                task.cancel()
        print("Interrupted. Tasks cancelled.")
        return None
