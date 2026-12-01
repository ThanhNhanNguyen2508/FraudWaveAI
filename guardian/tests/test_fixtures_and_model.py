import json
from pathlib import Path

import pytest

from fraudweave_guardian.claim_frame import DEFAULT_MODEL_DIR, TorchClaimFramePredictor
from fraudweave_guardian.contracts import ScreenRequest, ScreenResponse

FIXTURES = sorted(
    (Path(__file__).resolve().parents[1] / "contracts/fixtures/screen").glob("*.json")
)


def test_there_are_five_screen_fixtures():
    assert len(FIXTURES) == 5


@pytest.mark.parametrize("path", FIXTURES, ids=lambda p: p.stem)
def test_fixture_matches_the_contract(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    ScreenRequest.model_validate(data["request"])
    response = ScreenResponse.model_validate(data["response"])
    assert (response.screening_id is None) == (response.tier == 0 and not response.claim_context)
    assert data["request"]["message"]["text"] not in json.dumps(
        data["response"], ensure_ascii=False
    )


needs_model = pytest.mark.skipif(
    not (DEFAULT_MODEL_DIR / "claim-frame.safetensors").exists(), reason="model not downloaded"
)


@needs_model
@pytest.mark.parametrize("path", FIXTURES, ids=lambda p: p.stem)
def test_real_model_reproduces_fixture_tiers(path):
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
    from screen_text import build_engine

    engine = _engine_cache.setdefault("engine", build_engine())
    data = json.loads(path.read_text(encoding="utf-8"))
    result = engine.screen(ScreenRequest.model_validate(data["request"]))
    assert result.tier == data["response"]["tier"]


_engine_cache: dict = {}


@needs_model
def test_real_model_reads_the_claim():
    predictor = TorchClaimFramePredictor(DEFAULT_MODEL_DIR)
    frame = predictor.predict("Công an quận 1 yêu cầu anh chuyển tiền vào tài khoản tạm giữ ngay")
    assert frame.voice == "speaks_as"
    assert "transfer_money" in frame.actions()
    assert frame.spans_of("ORG")
