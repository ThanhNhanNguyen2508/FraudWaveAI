"""The supplemental eval loader refuses modified or mismatched sets (T-41); no database needed."""

import json
import shutil
from pathlib import Path

import pytest

from fraudweave.eval.dataset import FreezeError
from fraudweave.eval.supplemental import SUPPLEMENTAL_DIR, load_supplemental


def _copy(tmp_path: Path) -> Path:
    target = tmp_path / "eval_v03"
    shutil.copytree(SUPPLEMENTAL_DIR, target)
    return target


def test_the_real_set_loads_by_default_with_143_cases_and_the_live_policy() -> None:
    loaded = load_supplemental()

    assert len(loaded.cases) == 143 and len(loaded.labels) == 143
    assert loaded.freeze.policy_version == "st-policy-0.4"


@pytest.mark.parametrize("name", ["cases.json", "labels.json", "world.json", "design.json"])
def test_a_modified_frozen_file_is_refused(tmp_path: Path, name: str) -> None:
    folder = _copy(tmp_path)
    path = folder / name
    path.write_bytes(path.read_bytes() + b" ")

    with pytest.raises(FreezeError, match="changed"):
        load_supplemental(folder)


def test_a_missing_or_extra_file_is_refused(tmp_path: Path) -> None:
    extra = _copy(tmp_path)
    (extra / "extra.json").write_text("{}", "utf-8")
    missing = tmp_path / "missing"
    shutil.copytree(SUPPLEMENTAL_DIR, missing)
    (missing / "design.json").unlink()

    for folder in (extra, missing):
        with pytest.raises(FreezeError, match="frozen list"):
            load_supplemental(folder)


def test_an_unfrozen_folder_is_refused(tmp_path: Path) -> None:
    folder = _copy(tmp_path)
    (folder / "FREEZE.json").unlink()

    with pytest.raises(FreezeError, match="no FREEZE"):
        load_supplemental(folder)


def test_a_set_frozen_for_another_policy_version_is_refused_unless_explicitly_allowed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import fraudweave.eval.supplemental as module

    monkeypatch.setattr(module, "POLICY_VERSION", "st-policy-9.9")

    with pytest.raises(FreezeError, match="frozen for st-policy-0.4, policy is st-policy-9.9"):
        load_supplemental()
    # the drift bypass still loads it (the freeze itself verifies)
    assert len(load_supplemental(allow_policy_mismatch=True).cases) == 143


def test_the_freeze_hashes_do_not_depend_on_line_endings(tmp_path: Path) -> None:
    folder = _copy(tmp_path)
    for name in ("cases.json", "labels.json", "world.json", "design.json"):
        path = folder / name
        path.write_bytes(path.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))

    assert len(load_supplemental(folder).cases) == 143  # a Windows checkout still verifies


def test_the_freeze_lists_exactly_the_four_data_files() -> None:
    freeze = json.loads((SUPPLEMENTAL_DIR / "FREEZE.json").read_text("utf-8"))

    assert sorted(freeze["files"]) == ["cases.json", "design.json", "labels.json", "world.json"]
