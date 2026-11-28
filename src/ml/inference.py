"""An async batching adapter; the durable transport owns acknowledgement/retry."""

import asyncio


async def run_inference(queue: asyncio.Queue, service, publish, *, batch_size=32, timeout=0.1):
    """Consume feature dictionaries and publish real results off the event loop.

    Queue items are (window_id, features). Publish failures propagate so a durable
    consumer can retry instead of acknowledging a dropped anomaly result.
    """
    while True:
        first = await queue.get()
        batch = [first]
        deadline = asyncio.get_running_loop().time() + timeout
        while len(batch) < batch_size:
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                break
            try:
                batch.append(await asyncio.wait_for(queue.get(), remaining))
            except TimeoutError:
                break
        results = await asyncio.to_thread(service.score_batch, [features for _, features in batch])
        for (window_id, _), result in zip(batch, results):
            await publish({"window_id": window_id, **result})
            queue.task_done()
