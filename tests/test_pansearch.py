import json

import httpx
import pytest

from cinebridge.connectors import PanSearchSource, normalize_pansearch_url
from cinebridge.core import Store, canonical_resource_link
from cinebridge.engine import Engine
from cinebridge.quark import share_info_hash

BASE = "https://pan.shurongshequ.com"
SHARE = "https://pan.quark.cn/s/abcd1234efgh"
ENC_A = "/2K1+encrypted-aaa"
ENC_B = "/2K1+encrypted-bbb"
ENC_C = "/2K1+encrypted-ccc"
QUARK_COOKIE = "__pus=x; __puus=y; ctoken=z"


def _sse(*rows, done="data: [DONE]"):
    lines = ["线路：夸克网盘", "not-json"]
    for row in rows:
        lines.append("data: " + json.dumps(row, ensure_ascii=False))
    lines.append(done)
    return "\n".join(lines) + "\n"


def _item(title, url, status="success", datetime="2026-12-01 12:00:00"):
    return {
        "title": title,
        "url": url,
        "datetime": datetime,
        "is_type": 0,
        "stoken": "tok",
        "verification_status": status,
    }


def test_normalize_pansearch_url_rejects_illegal_schemes_and_credentials():
    assert normalize_pansearch_url("") == BASE
    assert normalize_pansearch_url("https://pan.example/path/") == "https://pan.example/path"
    for bad in (
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https://user:pass@pan.example",
        "https://pan.example/?x=1",
        "https://pan.example/#frag",
        "ftp://pan.example",
    ):
        with pytest.raises(ValueError):
            normalize_pansearch_url(bad)


def test_pansearch_sse_ignores_non_json_and_deduplicates():
    calls = []

    def handle(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        assert request.url.path == "/api/other/web_search"
        assert request.url.params["title"] == "沙丘2"
        assert request.url.params["is_type"] == "0"
        body = _sse(
            _item("沙丘2 2160p", ENC_A),
            _item("沙丘2 重复", ENC_A),
            _item("沙丘2 失败", ENC_B, status="failed"),
            _item("沙丘2 1080p", ENC_C, status="success"),
            done="[DONE]",
        )
        return httpx.Response(200, text=body, headers={"content-type": "text/event-stream"})

    src = PanSearchSource(
        {"url": BASE, "only_verified": True},
        httpx.Client(transport=httpx.MockTransport(handle)),
    )
    result = src.search("沙丘2")
    assert [x["ref"] for x in result] == [ENC_A, ENC_C]
    assert all(x["format"] == "quark_share" for x in result)
    assert result[0]["verified"] is True
    assert result[0]["datetime"] == "2026-12-01 12:00:00"
    assert result[0]["name"].startswith("沙丘2")
    assert calls


def test_pansearch_only_verified_switch():
    body = _sse(
        _item("成功", ENC_A, status="success"),
        _item("失败", ENC_B, status="failed"),
        _item("未知", ENC_C, status="pending"),
    )

    def handle(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=body)

    verified = PanSearchSource(
        {"url": BASE, "only_verified": True},
        httpx.Client(transport=httpx.MockTransport(handle)),
    ).search("片")
    assert [x["ref"] for x in verified] == [ENC_A]
    assert verified[0]["verified"] is True

    loose = PanSearchSource(
        {"url": BASE, "only_verified": False},
        httpx.Client(transport=httpx.MockTransport(handle)),
    ).search("片")
    assert [x["ref"] for x in loose] == [ENC_A, ENC_C]
    assert loose[0]["verified"] is True
    assert loose[1]["verified"] is False


def test_pansearch_caps_results_at_fifty():
    rows = [_item(f"影片{i}", f"/enc-{i}") for i in range(60)]

    def handle(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=_sse(*rows))

    src = PanSearchSource({"url": BASE}, httpx.Client(transport=httpx.MockTransport(handle)))
    result = src.search("影片")
    assert len(result) == 50
    assert result[0]["ref"] == "/enc-0"
    assert result[-1]["ref"] == "/enc-49"


def test_pansearch_resolve_calls_save_url_for_encrypted_ref():
    seen = {}

    def handle(request: httpx.Request) -> httpx.Response:
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={"code": 200, "data": {"title": "沙丘2", "url": SHARE + "?pwd=ab12"}},
        )

    src = PanSearchSource({"url": BASE}, httpx.Client(transport=httpx.MockTransport(handle)))
    share = src.resolve({"ref": ENC_A, "title": "沙丘2"})
    assert share == SHARE + "?pwd=ab12"
    assert seen["path"] == "/api/other/save_url"
    assert seen["body"] == {"url": ENC_A, "title": "沙丘2"}


def test_pansearch_resolve_skips_save_url_when_share_already_present():
    def handle(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"save_url should not be called: {request.url}")

    src = PanSearchSource({"url": BASE}, httpx.Client(transport=httpx.MockTransport(handle)))
    assert src.resolve({"ref": SHARE, "title": "沙丘2"}) == SHARE
    assert src.resolve({"ref": "https://pan.quark.cn/s/zzzz9999", "title": "X"}) == "https://pan.quark.cn/s/zzzz9999"
    assert src.resolve({"url": "pan.quark.cn/s/abcd1234efgh", "title": "X"}) == SHARE


def test_pansearch_connectivity_check():
    def handle(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/other/local_search_check"
        assert request.url.params["title"] == "test"
        assert request.url.params["is_type"] == "0"
        return httpx.Response(200, json={"code": 200, "msg": "ok"})

    src = PanSearchSource({"url": BASE}, httpx.Client(transport=httpx.MockTransport(handle)))
    assert src.test() is True

    bad = PanSearchSource(
        {"url": BASE},
        httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"code": 500}))),
    )
    with pytest.raises(ValueError, match="连通性"):
        bad.test()


def test_pansearch_test_and_resolve_map_502_to_chinese_error():
    src = PanSearchSource(
        {"url": BASE},
        httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(502, text="Bad Gateway"))),
    )
    with pytest.raises(ValueError, match="网盘搜索服务暂不可用"):
        src.test()
    with pytest.raises(ValueError, match="夸克分享链接解析失败"):
        src.resolve({"ref": ENC_A, "title": "沙丘2"})


def test_store_accepts_pansearch_kind_and_defaults(tmp_path):
    store = Store(tmp_path)
    saved = store.save_connection({"name": "网盘搜索", "kind": "pansearch", "config": {}})
    private = store.connection(saved["id"], private=True)
    assert private["config"]["url"] == BASE
    assert private["config"]["only_verified"] is True
    with pytest.raises(ValueError):
        store.save_connection(
            {"name": "坏地址", "kind": "pansearch", "config": {"url": "file:///tmp/x"}}
        )


def test_pansearch_connection_can_be_edited_and_toggled(tmp_path):
    store = Store(tmp_path)
    saved = store.save_connection(
        {
            "name": "网盘搜索",
            "kind": "pansearch",
            "config": {"url": BASE, "only_verified": True},
            "enabled": True,
        }
    )
    edited = store.save_connection(
        {
            "id": saved["id"],
            "name": "网盘搜索改",
            "kind": "pansearch",
            "config": {"url": "https://pan.example", "only_verified": False},
            "enabled": True,
        }
    )
    private = store.connection(saved["id"], private=True)
    assert edited["name"] == "网盘搜索改"
    assert private["config"] == {"url": "https://pan.example", "only_verified": False}
    assert "token" not in private["config"]
    assert "username" not in private["config"]
    assert "password" not in private["config"]

    disabled = store.save_connection(
        {
            "id": saved["id"],
            "name": "网盘搜索改",
            "kind": "pansearch",
            "config": {"url": "https://pan.example", "only_verified": False},
            "enabled": False,
        }
    )
    assert disabled["enabled"] == 0
    enabled = store.save_connection(
        {
            "id": saved["id"],
            "name": "网盘搜索改",
            "kind": "pansearch",
            "config": {"url": "https://pan.example", "only_verified": False},
            "enabled": True,
        }
    )
    assert enabled["enabled"] == 1


def test_pansearch_connection_api_edit_and_toggle(tmp_path):
    from fastapi.testclient import TestClient

    from cinebridge.app import create_app

    client = TestClient(create_app(tmp_path, worker=False))
    created = client.post(
        "/api/connections",
        json={
            "name": "网盘搜索",
            "kind": "pansearch",
            "config": {"url": BASE, "only_verified": True},
            "enabled": True,
        },
    )
    assert created.status_code == 200
    cid = created.json()["id"]

    edited = client.post(
        "/api/connections",
        json={
            "id": cid,
            "name": "网盘搜索改",
            "kind": "pansearch",
            "config": {"url": "https://pan.example", "only_verified": False},
            "enabled": True,
        },
    )
    assert edited.status_code == 200
    assert edited.json()["config"]["url"] == "https://pan.example"
    assert edited.json()["config"]["only_verified"] is False

    disabled = client.post(
        "/api/connections",
        json={
            "id": cid,
            "name": "网盘搜索改",
            "kind": "pansearch",
            "config": {"url": "https://pan.example", "only_verified": False},
            "enabled": False,
        },
    )
    assert disabled.status_code == 200
    assert disabled.json()["enabled"] == 0

    enabled = client.post(
        "/api/connections",
        json={
            "id": cid,
            "name": "网盘搜索改",
            "kind": "pansearch",
            "config": {"url": "https://pan.example", "only_verified": False},
            "enabled": True,
        },
    )
    assert enabled.status_code == 200
    assert enabled.json()["enabled"] == 1


def _bind_drives(store, quark=True, p115=False):
    quark_conn = None
    p115_conn = None
    if quark:
        quark_conn = store.save_connection(
            {
                "name": "夸克",
                "kind": "quark",
                "config": {"cookie": QUARK_COOKIE, "root": "/Cue影音"},
            }
        )
    if p115:
        p115_conn = store.save_connection(
            {
                "name": "115",
                "kind": "p115",
                "config": {"cookie": "UID=1_A1_1; CID=x; SEID=y", "root": "/Cue影音"},
            }
        )
    return quark_conn, p115_conn


def test_engine_search_resolve_and_enqueue_quark_share(tmp_path, monkeypatch):
    store = Store(tmp_path)
    source = store.save_connection(
        {"name": "网盘搜索", "kind": "pansearch", "config": {"url": BASE, "only_verified": True}}
    )
    quark_conn, p115_conn = _bind_drives(store, quark=True, p115=True)
    save_calls = []

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/other/web_search":
            return httpx.Response(
                200,
                text=_sse(_item("沙丘2 2160p", ENC_A), _item("直出分享", SHARE)),
            )
        if request.url.path == "/api/other/save_url":
            save_calls.append(json.loads(request.content))
            return httpx.Response(200, json={"code": 200, "data": {"title": "沙丘2", "url": SHARE}})
        raise AssertionError(f"unexpected {request.url}")

    monkeypatch.setattr(
        "cinebridge.engine.PanSearchSource",
        lambda config: PanSearchSource(config, httpx.Client(transport=httpx.MockTransport(handle))),
    )
    engine = Engine(store)
    found = engine.search("沙丘2")
    items = [x for x in found["items"] if x.get("format") == "quark_share"]
    assert len(items) == 2
    encrypted = next(x for x in items if x["ref"] == ENC_A)
    direct = next(x for x in items if x["ref"] == SHARE)

    resolved = engine.resolve(encrypted["id"])
    assert resolved == SHARE
    assert save_calls == [{"url": ENC_A, "title": encrypted["title"]}]
    cached = store.resource(encrypted["id"])
    assert cached["magnet"] == SHARE
    assert cached["info_hash"] == share_info_hash("abcd1234efgh")

    direct_resolved = engine.resolve(direct["id"])
    assert direct_resolved == SHARE
    assert len(save_calls) == 1

    task = engine.enqueue_resource(encrypted["id"])
    assert task["downloader_id"] == quark_conn["id"]
    assert task["magnet"] == SHARE
    assert task["info_hash"] == share_info_hash("abcd1234efgh")
    assert task["status"] == "queued"

    with pytest.raises(ValueError, match="夸克分享链接仅支持转存到夸克网盘"):
        engine.enqueue_resource(encrypted["id"], p115_conn["id"])

    submitted = []

    class DummyQuark:
        def __init__(self, _config):
            pass

        def prepare(self, folder):
            return "fid"

        def submit(self, magnet, folder):
            submitted.append((magnet, folder))

        def status(self, info_hash, folder=""):
            return {"status": "finished", "progress": 100}

        def media_files(self, folder):
            return [folder.rstrip("/") + "/Dune.mkv"]

        def close(self):
            pass

    engine.downloader_factory = lambda c: DummyQuark(c["config"])
    engine.tick()
    done = store.task(task["id"])
    assert done["status"] == "completed"
    assert submitted and submitted[0][0] == SHARE
    assert source["id"]


def test_engine_enqueue_quark_share_without_quark_drive_errors(tmp_path):
    store = Store(tmp_path)
    source = store.save_connection({"name": "网盘搜索", "kind": "pansearch", "config": {"url": BASE}})
    _bind_drives(store, quark=False, p115=True)
    item = store.cache_resource(
        {
            "title": "沙丘2",
            "name": "沙丘2",
            "format": "quark_share",
            "ref": ENC_A,
            "verified": True,
        },
        source["id"],
    )
    engine = Engine(store)
    with pytest.raises(ValueError, match="夸克分享链接仅支持转存到夸克网盘"):
        engine.enqueue_resource(item["id"])


def test_canonical_resource_link_supports_magnet_and_share():
    magnet, info_hash = canonical_resource_link("magnet:?xt=urn:btih:" + "ab" * 20)
    assert magnet.startswith("magnet:?")
    assert info_hash == "ab" * 20
    share, share_hash = canonical_resource_link(SHARE)
    assert share == SHARE
    assert share_hash == share_info_hash("abcd1234efgh")


def test_pansearch_connection_api_and_test_endpoint(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from cinebridge.app import create_app

    app = create_app(tmp_path, worker=False)
    client = TestClient(app)
    saved = client.post(
        "/api/connections",
        json={
            "name": "网盘搜索",
            "kind": "pansearch",
            "config": {"url": BASE, "only_verified": True},
        },
    )
    assert saved.status_code == 200
    body = saved.json()
    assert body["kind"] == "pansearch"
    assert body["config"]["url"] == BASE
    assert body["config"]["only_verified"] is True

    def handle(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/other/local_search_check"
        return httpx.Response(200, json={"code": 200})

    monkeypatch.setattr(
        "cinebridge.engine.PanSearchSource",
        lambda config: PanSearchSource(config, httpx.Client(transport=httpx.MockTransport(handle))),
    )
    tested = client.post(f"/api/connections/{body['id']}/test")
    assert tested.status_code == 200
    assert tested.json()["ok"] is True

    bad = client.post(
        "/api/connections",
        json={"name": "坏", "kind": "pansearch", "config": {"url": "javascript:alert(1)"}},
    )
    assert bad.status_code == 400
