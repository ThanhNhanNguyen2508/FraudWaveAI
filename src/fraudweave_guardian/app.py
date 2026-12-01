"""One app for the demo: TV3's SafeTransfer backend + Guardian's `/v1/screen`, one shared cache.

    uv run uvicorn fraudweave_guardian.app:app --no-access-log --no-proxy-headers

Until TV3 applies the two-line patch in docs/tv3-integration.md, TV3's `get_service` builds its own
screening cache, so this module overrides that dependency with a copy that reads
`app.state.screening_cache`. That makes the flow work end to end today:
`/v1/screen` -> screening_id -> `/v1/transfer-risk` (or `/web`) -> claim used.
"""

import os

from fastapi import FastAPI, Request
from fraudweave.api import deps as tv3_deps
from fraudweave.api.main import create_app as create_tv3_app
from fraudweave.safetransfer.name_inquiry_mock import NameInquiryMock
from fraudweave.safetransfer.service import TransferRiskService
from fraudweave.storage.db import make_session_factory

from fraudweave_guardian.api import PRELOAD_ENV, install_guardian


def _service_with_shared_cache(request: Request) -> TransferRiskService:
    """TV3's `get_service`, except the screening cache is the one Guardian writes to."""
    state = request.app.state
    settings = tv3_deps.get_settings(request)
    with state.lock:
        if state.service is None:
            name_inquiry = NameInquiryMock.from_file(settings.name_inquiry_file, settings.hmac_key)
            state.service = TransferRiskService(
                make_session_factory(tv3_deps._engine(state, settings)),
                settings.hmac_key,
                name_inquiry,
                state.screening_cache,
            )
        return state.service


def create_app() -> FastAPI:
    app = install_guardian(create_tv3_app())
    app.dependency_overrides[tv3_deps.get_service] = _service_with_shared_cache
    if os.environ.get(PRELOAD_ENV, "").strip() == "1":
        from fraudweave_guardian.claim_frame import TorchClaimFramePredictor, model_dir_from_env

        predictor = TorchClaimFramePredictor(model_dir_from_env())
        predictor.load()  # fail fast if the model is missing; reused by the engine
        app.state.guardian_predictor = predictor
    return app


app = create_app()
