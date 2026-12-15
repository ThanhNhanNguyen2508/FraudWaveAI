import json

import pytest
from fastapi.testclient import TestClient

from fraudwave_atlas.app import Config, create_app
from fraudwave_atlas.corpus import Corpus


def client():
    return TestClient(create_app(config=Config(sim=False, real_data=False)), base_url="http://localhost")


@pytest.mark.parametrize(
    "path,marker",
    [("/", 'id="check-form"'), ("/atlas", 'id="graph"'), ("/dang-nhap", "Bản demo, đừng nhập mật khẩu thật")],
)
def test_each_page_has_its_route(path, marker):
    r = client().get(path)
    assert r.status_code == 200 and marker in r.text


def test_the_login_page_asks_for_no_secret():
    page = client().get("/dang-nhap").text
    assert "<input" not in page and "password" not in page.lower()


def test_the_pages_load_nothing_from_another_host():
    c = client()
    for name in ("home.html", "login.html", "index.html", "site.css", "chat.css", "fonts/fonts.css"):
        text = c.get(f"/{name}").text
        assert 'src="http' not in text and "url(http" not in text and '<link rel="stylesheet" href="http' not in text


def test_synthetic_warnings_give_no_counts_and_no_province_split():
    out = client().get("/api/trending").json()
    assert out["synthetic"] and out["types"] and out["provinces"] is None
    assert all(t["count"] is None for t in out["types"])


def corpus_of(tmp_path, n):
    places = ["Đà Nẵng", "Hà Nội", "Cần Thơ"]
    rows = [
        {
            "id": f"r{i}",
            "date": "2026-12-10",
            "province_raw": places[i % 3],
            "scam_type": "investment" if i % 4 else "loan",
            "summary_vi": "Cảnh báo mời góp vốn.",
            "source_url": "https://example.org/x",
            "source_name": "Nguồn thử",
        }
        for i in range(n)
    ]
    path = tmp_path / "c.jsonl"
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")
    return Corpus(path)


def test_provinces_are_split_only_when_there_is_enough_real_data(tmp_path):
    assert corpus_of(tmp_path, 19).trending()["provinces"] is None
    out = corpus_of(tmp_path, 24).trending()
    assert sum(p["count"] for p in out["provinces"]) == 24
    assert out["types"][0] == {**out["types"][0], "type": "investment", "count": 18}
