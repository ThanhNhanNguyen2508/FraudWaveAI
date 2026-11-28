"""ProcessQrDecoder with REAL worker processes (T-12, D-054): the resource bounds that matter.

These tests start actual processes, so they are slower than the rest (a cold worker takes about
a second to start on Windows) and are limited to what a stand-in cannot show: that a job over its
time budget is killed rather than abandoned, that its slot comes back, that concurrency and the
waiting line are bounded, and that a dead worker is reported as an infrastructure failure.
"""

import asyncio
import contextlib
import io
import os
import time
from collections.abc import Callable, Iterator

import anyio
import psutil
import pytest
from anyio import BrokenWorkerProcess
from PIL import Image

from fraudweave.api import qr_decoder
from fraudweave.api.qr_decoder import (
    ProcessQrDecoder,
    QrDecoderOverloaded,
    QrDecoderUnavailable,
    QrDecodeTimeout,
)
from fraudweave.common.vietqr.decode_image import InvalidImageError
from fraudweave.common.vietqr.encode import encode_vietqr

PAYLOAD = encode_vietqr("970436", "9990000000001")
QrImage = Callable[..., bytes]


def _direct_children() -> set[int]:
    return {child.pid for child in psutil.Process().children()}


def _all_children() -> set[int]:
    return {child.pid for child in psutil.Process().children(recursive=True)}


def _gone(pids: set[int]) -> bool:
    return not any(psutil.pid_exists(pid) for pid in pids)


@pytest.fixture(autouse=True)
def no_workers_left_behind() -> Iterator[None]:
    before = _all_children()
    yield
    deadline = time.monotonic() + 3
    while _all_children() - before and time.monotonic() < deadline:
        time.sleep(0.1)
    assert not _all_children() - before, "a decode worker process outlived its test"


def _blank_png() -> bytes:
    buffer = io.BytesIO()
    Image.new("RGB", (300, 300), "white").save(buffer, "PNG")
    return buffer.getvalue()


# --- normal operation ---------------------------------------------------------------------


def test_a_valid_image_is_decoded_in_a_separate_process(qr_image: QrImage) -> None:
    async def main() -> tuple[str, set[int]]:
        decoded = await ProcessQrDecoder().decode(qr_image(PAYLOAD))
        return decoded, _direct_children()

    decoded, workers = asyncio.run(main())

    assert decoded == PAYLOAD
    assert workers, "the decode ran in this process: no worker process was started"


def test_an_unreadable_image_raises_the_same_error_as_in_process_decoding() -> None:
    with pytest.raises(InvalidImageError, match="No readable QR"):
        asyncio.run(ProcessQrDecoder().decode(_blank_png()))


def test_a_second_decode_reuses_the_warm_worker(qr_image: QrImage) -> None:
    async def main() -> tuple[set[int], set[int]]:
        decoder = ProcessQrDecoder()
        await decoder.decode(qr_image(PAYLOAD))
        first = _direct_children()
        await decoder.decode(qr_image(PAYLOAD))
        return first, _direct_children()

    first, second = asyncio.run(main())

    assert first == second


def test_a_cold_start_is_not_charged_to_the_decode_budget(qr_image: QrImage) -> None:
    # Starting a worker takes about a second; a 0.5 s budget would fail every cold request if the
    # start were inside it.
    async def main() -> str:
        return await ProcessQrDecoder(run_timeout=0.5).decode(qr_image(PAYLOAD))

    assert asyncio.run(main()) == PAYLOAD


@pytest.mark.parametrize("failure", ["broken", "oserror", "never-starts"])
def test_a_worker_that_cannot_start_is_unavailable_not_a_bad_image(
    monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    # No real process is started: a stand-in for AnyIO's run_sync fails the way a broken machine
    # would (spawn error, init failure, or a start that never finishes).
    async def fake_run_sync(function, *args, **kwargs):
        if failure == "broken":
            raise BrokenWorkerProcess
        if failure == "oserror":
            raise OSError("cannot start process")
        await anyio.sleep(30)

    monkeypatch.setattr(qr_decoder.to_process, "run_sync", fake_run_sync)
    decoder = ProcessQrDecoder(start_timeout=0.1)

    with pytest.raises(QrDecoderUnavailable):
        asyncio.run(decoder.decode(bytes([0x89]) + b"PNG"))


def test_a_worker_does_not_see_the_apis_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FW_HMAC_KEY", "secret-value-for-test")
    monkeypatch.setenv("DATABASE_URL", "postgresql://secret")
    monkeypatch.setenv("FW_WORKER_VISIBLE_MARKER", "inherited")

    async def main() -> tuple[object, object, object]:
        decoder = ProcessQrDecoder(function=os.getenv)
        return (
            await decoder.decode("FW_HMAC_KEY"),  # type: ignore[arg-type]
            await decoder.decode("DATABASE_URL"),  # type: ignore[arg-type]
            await decoder.decode("FW_WORKER_VISIBLE_MARKER"),  # type: ignore[arg-type]
        )

    key, database, marker = asyncio.run(main())

    assert (key, database) == (None, None)  # dropped by warm_up in the worker
    assert marker == "inherited"  # the worker does inherit the rest of the environment


# --- the time limit really kills ----------------------------------------------------------


def test_a_job_over_its_budget_is_killed_not_abandoned(
    qr_image: QrImage, adversarial_png: bytes
) -> None:
    async def main() -> tuple[float, set[int], bool]:
        warm = ProcessQrDecoder(run_timeout=15)
        await warm.decode(
            qr_image(PAYLOAD)
        )  # a started worker, so the budget is not spent on spawn
        busy_workers = _all_children()
        strict = ProcessQrDecoder(run_timeout=1.0)
        started = time.monotonic()
        with pytest.raises(QrDecodeTimeout):
            await strict.decode(adversarial_png)  # about 15 s of work without the limit
        elapsed = time.monotonic() - started
        await asyncio.sleep(0.3)
        return elapsed, busy_workers, _gone(busy_workers)

    elapsed, busy_workers, killed = asyncio.run(main())

    assert busy_workers
    assert elapsed < 2.5, f"the caller waited {elapsed:.1f}s for a 1 s budget"
    assert killed, "the worker that was over budget is still running"


def test_after_a_kill_the_slot_is_free_and_the_next_valid_image_works(
    qr_image: QrImage, adversarial_png: bytes
) -> None:
    async def main() -> list[str]:
        decoder = ProcessQrDecoder(workers=1, run_timeout=2.5, queue_timeout=0.5, max_waiting=1)
        outcomes = []
        for _ in range(2):  # two kills in a row: a leaked slot would block the second one
            with pytest.raises(QrDecodeTimeout):
                await decoder.decode(adversarial_png)
            outcomes.append("timeout")
        outcomes.append(await decoder.decode(qr_image(PAYLOAD)))
        return outcomes

    assert asyncio.run(main()) == ["timeout", "timeout", PAYLOAD]


def test_cancelling_a_request_kills_its_worker_and_frees_the_slot(
    qr_image: QrImage, adversarial_png: bytes
) -> None:
    # A client that disconnects cancels its request; the worker must not keep burning CPU.
    async def main() -> tuple[bool, str]:
        decoder = ProcessQrDecoder(workers=1, run_timeout=20, queue_timeout=0.5, max_waiting=1)
        await decoder.decode(qr_image(PAYLOAD))
        busy_workers = _all_children()
        job = asyncio.create_task(decoder.decode(adversarial_png))
        await asyncio.sleep(1.0)
        job.cancel()
        with pytest.raises(asyncio.CancelledError):
            await job
        await asyncio.sleep(0.3)
        return _gone(busy_workers), await decoder.decode(qr_image(PAYLOAD))

    killed, next_result = asyncio.run(main())

    assert killed
    assert next_result == PAYLOAD


# --- bounded concurrency and queue --------------------------------------------------------


def test_never_more_than_the_configured_workers_run_at_once() -> None:
    async def main() -> int:
        decoder = ProcessQrDecoder(
            workers=2, max_waiting=4, queue_timeout=10, run_timeout=20, function=time.sleep
        )
        peak = 0

        async def watch() -> None:
            nonlocal peak
            while True:
                peak = max(peak, len(_direct_children()))
                await asyncio.sleep(0.05)

        watcher = asyncio.create_task(watch())
        jobs = [decoder.decode(1.0) for _ in range(4)]  # type: ignore[arg-type]
        await asyncio.gather(*jobs)
        watcher.cancel()
        return peak

    # time.sleep stands in for a slow decode, so the test does not depend on OpenCV timing.
    assert asyncio.run(main()) == 2


def test_the_waiting_line_is_bounded_and_excess_requests_are_refused_at_once() -> None:
    async def main() -> list[str]:
        decoder = ProcessQrDecoder(
            workers=2, max_waiting=2, queue_timeout=0.3, run_timeout=20, function=time.sleep
        )

        async def one() -> str:
            try:
                await decoder.decode(1.5)  # type: ignore[arg-type]
            except QrDecoderOverloaded:
                return "overloaded"
            return "ok"

        return list(await asyncio.gather(*(one() for _ in range(6))))

    outcomes = asyncio.run(main())

    # 2 run, 2 wait and give up after 0.3 s, 2 find the waiting line full.
    assert sorted(outcomes) == ["ok", "ok", "overloaded", "overloaded", "overloaded", "overloaded"]


def test_a_waiting_request_is_served_when_a_slot_frees_in_time() -> None:
    async def main() -> list[str]:
        decoder = ProcessQrDecoder(
            workers=1, max_waiting=2, queue_timeout=10, run_timeout=20, function=time.sleep
        )
        await decoder.decode(0.0)  # type: ignore[arg-type]  # start the worker
        results = await asyncio.gather(
            *(decoder.decode(0.4) for _ in range(3))  # type: ignore[arg-type]
        )
        return ["ok" for _ in results]

    assert asyncio.run(main()) == ["ok", "ok", "ok"]


def test_refused_requests_do_not_leak_waiting_slots() -> None:
    async def main() -> int:
        decoder = ProcessQrDecoder(
            workers=1, max_waiting=1, queue_timeout=0.2, run_timeout=20, function=time.sleep
        )
        await decoder.decode(0.0)  # type: ignore[arg-type]

        async def try_decode() -> None:
            with contextlib.suppress(QrDecoderOverloaded):
                await decoder.decode(0.8)  # type: ignore[arg-type]

        await asyncio.gather(*(try_decode() for _ in range(5)))
        return decoder._waiting

    assert asyncio.run(main()) == 0


# --- infrastructure failure ---------------------------------------------------------------


def test_a_worker_that_dies_is_an_infrastructure_error_and_the_pool_recovers(
    qr_image: QrImage,
) -> None:
    async def main() -> str:
        crashing = ProcessQrDecoder(function=os._exit)
        with pytest.raises(QrDecoderUnavailable):
            await crashing.decode(3)  # type: ignore[arg-type]
        return await ProcessQrDecoder().decode(qr_image(PAYLOAD))

    assert asyncio.run(main()) == PAYLOAD
