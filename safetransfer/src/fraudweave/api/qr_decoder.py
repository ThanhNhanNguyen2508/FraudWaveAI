"""Run image decoding in worker processes with a hard time limit (T-12, D-054).

OpenCV cannot be interrupted: a crafted image of a few dozen KB held a thread for minutes (a
1600 px grid of tiny QR codes took 64 s), and decoding untrusted images in the API process would
let it starve `transfer-risk`. So every decode runs in a separate worker process (AnyIO
`to_process`), and a worker that exceeds its time budget is really killed (`TerminateProcess` on
Windows, SIGKILL elsewhere), not just abandoned.

Resource bounds, all constants below:
  * at most WORKERS decodes run at once, each in its own process with one OpenCV thread;
  * at most MAX_WAITING requests may wait for a free worker, for at most QUEUE_TIMEOUT_S each;
    anything beyond that is refused at once, so a burst cannot pile up held connections;
  * a decode gets RUN_TIMEOUT_S from the moment a started worker receives the job. Starting a
    worker (importing OpenCV: about 1 s on Windows, longer on a slow machine) is a separate step
    that has only a last-resort START_TIMEOUT_S, so a cold start is never charged to the image;
    if no worker can be started the answer is "unavailable", not "bad image". Worst case for one
    request: the start (about 1 s) plus RUN_TIMEOUT_S.

This is protection against exhaustion, not a security boundary:
  * AnyIO unpickles the worker's reply inside the API process, so a worker that has been taken
    over could still run code there. Process isolation protects availability, not secrets.
  * A worker inherits the API's environment. `decode_image.warm_up` drops the known secrets from
    it, but that is a precaution, not a guarantee.
  * AnyIO re-imports the parent's `__main__` in each worker (as `__mp_main__`). A custom start
    script must guard its startup with `if __name__ == "__main__":`; `uvicorn` does.
  * `uvicorn --workers N` creates N decoders, so N times the processes, the per-key rate and the
    per-client concurrency gate.
"""

from collections.abc import Callable
from typing import Protocol

import anyio
from anyio import BrokenWorkerProcess, CapacityLimiter, Semaphore, WouldBlock, to_process

from fraudweave.common.vietqr.decode_image import decode_qr_image, warm_up

WORKERS = 2
MAX_WAITING = 4
QUEUE_TIMEOUT_S = 2.0
RUN_TIMEOUT_S = 3.0
START_TIMEOUT_S = 30.0  # last-resort valve for a worker that never starts (broken machine)


class QrDecodeTimeout(Exception):
    """The image could not be read within the time budget; the worker was killed."""


class QrDecoderOverloaded(Exception):
    """Every worker is busy and the waiting line is full or the wait ran out. Retry later."""


class QrDecoderUnavailable(Exception):
    """A worker process died or could not be started (infrastructure, not the caller's image)."""


class QrDecoder(Protocol):
    """What the route needs; tests inject a stand-in for the process pool."""

    async def decode(self, data: bytes) -> str: ...


class ProcessQrDecoder:
    """`await decoder.decode(image_bytes)` -> payload text, or one of the errors above.

    `InvalidImageError` raised inside the worker is passed through unchanged. Create it where an
    event loop is running or let the first use create the primitives; it belongs to one app.
    """

    def __init__(
        self,
        *,
        workers: int = WORKERS,
        max_waiting: int = MAX_WAITING,
        queue_timeout: float = QUEUE_TIMEOUT_S,
        run_timeout: float = RUN_TIMEOUT_S,
        start_timeout: float = START_TIMEOUT_S,
        function: Callable[..., str] = decode_qr_image,
    ) -> None:
        self._slots = Semaphore(workers)
        # AnyIO's process pool has its own limiter (the CPU count by default); the slots above
        # already allow at most `workers` jobs, so this one only has to be no smaller.
        self._process_limiter = CapacityLimiter(workers)
        self._max_waiting = max_waiting
        self._queue_timeout = queue_timeout
        self._run_timeout = run_timeout
        self._start_timeout = start_timeout
        self._function = function
        self._waiting = 0

    async def decode(self, data: bytes) -> str:
        await self._take_slot()
        try:
            return await self._run(data)
        finally:
            self._slots.release()

    async def _take_slot(self) -> None:
        try:
            self._slots.acquire_nowait()  # a free worker: no waiting, so the line does not count
            return
        except WouldBlock:
            pass
        if self._waiting >= self._max_waiting:
            raise QrDecoderOverloaded
        self._waiting += 1
        try:
            with anyio.fail_after(self._queue_timeout):
                await self._slots.acquire()
        except TimeoutError:
            raise QrDecoderOverloaded from None
        finally:
            self._waiting -= 1

    async def _start_worker(self) -> None:
        """Start a worker and leave it idle before the timed job, outside that job's budget.

        START_TIMEOUT_S is only a valve for a start that never ends. A start cancelled by that
        valve may leave the half-started process behind (AnyIO re-raises without killing it); the
        machine is broken at that point. A caller cancelled while the worker starts is fine:
        measured on Windows, the worker ends up idle and the next job reuses it.
        """
        try:
            with anyio.fail_after(self._start_timeout):
                await to_process.run_sync(warm_up, cancellable=True, limiter=self._process_limiter)
        except (TimeoutError, BrokenWorkerProcess, OSError) as exc:
            raise QrDecoderUnavailable from exc

    async def _run(self, data: bytes) -> str:
        await self._start_worker()
        try:
            with anyio.fail_after(self._run_timeout):
                # cancellable=True is what makes a cancelled job kill its worker process.
                return await to_process.run_sync(
                    self._function, data, cancellable=True, limiter=self._process_limiter
                )
        except TimeoutError:
            raise QrDecodeTimeout from None
        except (BrokenWorkerProcess, OSError) as exc:
            raise QrDecoderUnavailable from exc
