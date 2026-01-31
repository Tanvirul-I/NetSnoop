import asyncio

from netsnoop.core.async_utils import gather_with_concurrency


def test_gather_with_concurrency_limits_parallelism():
    current = 0
    peak = 0

    async def worker(delay: float) -> float:
        nonlocal current, peak
        current += 1
        peak = max(peak, current)
        await asyncio.sleep(delay)
        current -= 1
        return delay

    delays = [0.01 for _ in range(5)]
    results = asyncio.run(gather_with_concurrency(2, (worker(delay) for delay in delays)))

    assert sorted(results) == sorted(delays)
    assert peak <= 2
