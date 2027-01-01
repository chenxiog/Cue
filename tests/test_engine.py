import importlib.util
import json

import httpx


def setup(tmp_path, remote):
    assert importlib.util.find_spec("cinebridge.engine"), "durable job engine missing"
    from cinebridge.core import Store
    from cinebridge.engine import Engine

    s = Store(tmp_path)
    c = s.save_connection(
        {
            "name": "CD2",
            "kind": "cd2",
            "config": {"url": "http://localhost:19798", "token": "x", "root": "/115/Movies"},
        }
    )
    t = s.enqueue("Test", "magnet:?xt=urn:btih:" + "ab" * 20, c["id"], "/115/Movies")
    return s, Engine(s, downloader_factory=lambda c: remote), t


class Remote:
    def __init__(self):
        self.submissions = 0
        self.state = "downloading"
        self.files = []

    def prepare(self, folder):
        pass

    def submit(self, magnet, folder):
        self.submissions += 1

    def status(self, info_hash, folder):
        return {"status": self.state, "progress": 50}

    def media_files(self, folder):
        return self.files


def test_submit_then_verify_files_before_completion(tmp_path):
    remote = Remote()
    s, e, t = setup(tmp_path, remote)
    e.tick()
    assert s.task(t["id"])["status"] in ("submitted", "downloading")
    remote.state = "finished"
    e.tick()
    assert s.task(t["id"])["status"] == "downloaded"
    remote.files = [{"name": "Test.mkv", "path": "/115/Movies/Test/Test.mkv", "size": 100}]
    e.tick()
    assert s.task(t["id"])["status"] == "completed"
    assert remote.submissions == 1


def test_ambiguous_submission_never_automatically_resubmits(tmp_path):
    remote = Remote()

    def uncertain(*args):
        remote.submissions += 1
        raise TimeoutError("potential credential-bearing upstream error")

    remote.submit = uncertain
    remote.state = "unknown"
    s, e, t = setup(tmp_path, remote)
    e.tick()
    assert s.task(t["id"])["status"] == "needs_review"
    e.tick()
    assert remote.submissions == 1
    assert "credential-bearing" not in str(s.task(t["id"]))
    remote.state = "finished"
    remote.files = [{"name": "Test.mp4", "size": 100, "path": "/115/Movies/Test/Test.mp4"}]
    e.tick()
    assert s.task(t["id"])["status"] == "completed"


def test_subscription_baseline_and_new_item_dedup(tmp_path):
    remote = Remote()
    s, e, t = setup(tmp_path, remote)
    sub = s.save_subscription(
        {
            "name": "Mine",
            "user_id": "example",
            "statuses": ["wish"],
            "downloader_id": t["downloader_id"],
            "auto_download": False,
        }
    )
    e.ingest(sub["id"], [{"subject_id": "1", "title": "Old", "year": 2000}])
    assert s.watchlist()[0]["status"] == "baseline"
    e.ingest(
        sub["id"],
        [
            {"subject_id": "1", "title": "Old", "year": 2000},
            {"subject_id": "2", "title": "New", "year": 2020},
        ],
    )
    assert len(s.watchlist()) == 2
    assert next(x for x in s.watchlist() if x["subject_id"] == "2")["status"] == "waiting"
    assert len(s.tasks()) == 1


def test_visible_baseline_never_auto_downloads_old_items_that_reappear(tmp_path):
    s, e, t = setup(tmp_path, Remote())
    sub = s.save_subscription({"name": "Mine", "auto_download": True})
    e.ingest(
        sub["id"],
        [{"subject_id": "1", "title": "Old"}],
        snapshot={"visible": 1, "declared": 3, "visibility_gap": True},
    )
    baseline_date = s.subscription(sub["id"])["baseline_date"]
    e.ingest(
        sub["id"],
        [
            {"subject_id": "2", "title": "Restored", "marked_date": "2000-01-01"},
            {"subject_id": "3", "title": "Unknown"},
            {"subject_id": "4", "title": "Today", "marked_date": baseline_date},
            {"subject_id": "5", "title": "Future", "marked_date": "2099-01-01"},
        ],
    )
    states = {i["subject_id"]: i["status"] for i in s.watchlist()}
    assert states == {
        "1": "baseline",
        "2": "baseline",
        "3": "needs_review",
        "4": "needs_review",
        "5": "waiting",
    }
    assert "公开可见" in s.subscription(sub["id"])["message"]


def _quark_setup(tmp_path, remote):
    from cinebridge.core import Store
    from cinebridge.engine import Engine

    s = Store(tmp_path)
    c = s.save_connection(
        {
            "name": "夸克",
            "kind": "quark",
            "config": {"cookie": "__pus=x; __puus=y; ctoken=z", "root": "/Cue影音"},
        }
    )
    t = s.enqueue("沙丘2", "magnet:?xt=urn:btih:" + "cd" * 20, c["id"], "/Cue影音/沙丘2")
    return s, Engine(s, downloader_factory=lambda _conn: remote), t


class QuarkRemote:
    def __init__(self, submit_exc):
        self.submit_exc = submit_exc
        self.submissions = 0

    def prepare(self, folder):
        pass

    def submit(self, magnet, folder):
        self.submissions += 1
        raise self.submit_exc

    def status(self, info_hash, folder):
        return {"status": "unknown", "progress": 0}

    def media_files(self, folder):
        return []

    def close(self):
        pass


def test_engine_quark_timeout_submit_goes_to_needs_review(tmp_path):
    from cinebridge.quark import QuarkUpstreamError

    remote = QuarkRemote(QuarkUpstreamError("夸克服务请求超时，请稍后重试", 503, result_uncertain=True))
    s, e, t = _quark_setup(tmp_path, remote)
    e.tick()
    task = s.task(t["id"])
    assert task["status"] == "needs_review"
    assert "提交超时结果待核对" in task["message"]
    e.tick()
    assert remote.submissions == 1


def test_engine_quark_disconnect_submit_goes_to_needs_review(tmp_path):
    from cinebridge.quark import QuarkUpstreamError

    remote = QuarkRemote(QuarkUpstreamError("暂时无法连接夸克服务，请检查网络后重试", 502, result_uncertain=True))
    s, e, t = _quark_setup(tmp_path, remote)
    e.tick()
    task = s.task(t["id"])
    assert task["status"] == "needs_review"
    assert "提交超时结果待核对" in task["message"]


def test_engine_quark_explicit_upstream_error_is_failed_not_timeout(tmp_path):
    from cinebridge.quark import QuarkUpstreamError

    remote = QuarkRemote(QuarkUpstreamError("夸克服务暂时不可用，请稍后重试", 502))
    s, e, t = _quark_setup(tmp_path, remote)
    e.tick()
    task = s.task(t["id"])
    assert task["status"] == "failed"
    assert "提交超时" not in task["message"]
    assert "115" not in task["message"]
    assert "暂时不可用" in task["message"]


def test_engine_quark_parse_business_error_is_failed_with_reason(tmp_path):
    remote = QuarkRemote(ValueError("夸克离线配额不足，请检查会员状态或等待额度重置"))
    s, e, t = _quark_setup(tmp_path, remote)
    e.tick()
    task = s.task(t["id"])
    assert task["status"] == "failed"
    assert "配额不足" in task["message"]
    assert "提交超时" not in task["message"]
    assert "115 离线添加失败" not in task["message"]


def test_engine_quark_parse_stage_failure_is_failed_not_timeout(tmp_path):
    remote = QuarkRemote(ValueError("夸克未能解析该磁力，请稍后重试或改用分享链接"))
    s, e, t = _quark_setup(tmp_path, remote)
    e.tick()
    task = s.task(t["id"])
    assert task["status"] == "failed"
    assert "未能解析" in task["message"]
    assert "提交超时" not in task["message"]
    assert "115" not in task["message"]


QUARK_COOKIE = "__pus=x; __puus=y; ctoken=z"
SHARE_URL = "https://pan.quark.cn/s/abcd1234efgh"


def _quark_drive_handler(state: dict):
    created: dict[str, list[dict]] = {"0": []}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/file/sort"):
            pdir = request.url.params.get("pdir_fid", "0")
            rows = created.get(pdir, [])
            return httpx.Response(200, json={"code": 0, "data": {"list": rows, "_total": len(rows)}})
        if path.endswith("/file") and request.method == "POST":
            body = json.loads(request.content.decode() or "{}")
            name = body.get("file_name") or "folder"
            fid = f"fid-{name}"
            pdir = str(body.get("pdir_fid") or "0")
            created.setdefault(pdir, []).append(
                {"fid": fid, "file_name": name, "dir": True, "size": 0, "file_type": 0}
            )
            created.setdefault(fid, [])
            return httpx.Response(200, json={"code": 0, "data": {"fid": fid, "file_name": name}})
        if path.endswith("/offline/download/parse"):
            state["parsed"] = state.get("parsed", 0) + 1
            parse_resp = state.get("parse_response")
            if parse_resp is not None:
                return parse_resp
            return httpx.Response(
                200,
                json={
                    "code": 0,
                    "data": {
                        "token": "parse-token-m",
                        "finished": True,
                        "title": "Dune",
                        "files": [{"file_no": 0, "file_name": "Dune.2160p.mkv", "size": 1}],
                    },
                },
            )
        if path.endswith("/offline/download/submit"):
            state["submitted"] = state.get("submitted", 0) + 1
            submit_resp = state.get("submit_response")
            if submit_resp is not None:
                return submit_resp
            return httpx.Response(200, json={"code": 0, "data": {"task_id": "off-task-1"}})
        if path.endswith("/share/sharepage/token"):
            token_resp = state.get("share_token_response")
            if token_resp is not None:
                return token_resp
            return httpx.Response(200, json={"code": 0, "data": {"stoken": "stoken-xyz"}})
        if path.endswith("/share/sharepage/detail"):
            detail_resp = state.get("share_detail_response")
            if detail_resp is not None:
                return detail_resp
            return httpx.Response(
                200,
                json={
                    "code": 0,
                    "data": {
                        "list": [
                            {
                                "fid": "share-fid-1",
                                "file_name": "ShareMovie.mkv",
                                "dir": False,
                                "share_fid_token": "sft-1",
                                "size": 888,
                            }
                        ]
                    },
                },
            )
        if path.endswith("/share/sharepage/save"):
            state["saved"] = state.get("saved", 0) + 1
            save_resp = state.get("share_save_response")
            if save_resp is not None:
                return save_resp
            return httpx.Response(200, json={"code": 0, "data": {"task_id": "save-task-1"}})
        raise AssertionError(f"Unexpected URL: {request.url}")

    return handler


def _quark_engine_with_http(tmp_path, state, magnet):
    from cinebridge.core import Store
    from cinebridge.engine import Engine
    from cinebridge.quark import QuarkDrive

    store = Store(tmp_path)
    conn = store.save_connection(
        {
            "name": "夸克",
            "kind": "quark",
            "config": {"cookie": QUARK_COOKIE, "root": "/Cue影音"},
        }
    )
    task = store.enqueue("沙丘2", magnet, conn["id"], "/Cue影音")
    client = httpx.Client(transport=httpx.MockTransport(_quark_drive_handler(state)))
    engine = Engine(store, downloader_factory=lambda c: QuarkDrive(c["config"], http=client))
    return store, engine, task, client


def test_engine_quark_parse_502_or_unreadable_is_failed(tmp_path):
    magnet = "magnet:?xt=urn:btih:" + "cd" * 20
    for idx, response in enumerate(
        (
            httpx.Response(502, text="Bad Gateway"),
            httpx.Response(200, text="<!DOCTYPE html><html>login</html>"),
        )
    ):
        state = {"parse_response": response}
        store, engine, task, client = _quark_engine_with_http(tmp_path / f"parse-{idx}", state, magnet)
        try:
            engine.tick()
            row = store.task(task["id"])
            assert row["status"] == "failed"
            assert "提交超时" not in row["message"]
            assert row["message"]
            assert state.get("submitted", 0) == 0
        finally:
            client.close()


def test_engine_quark_submit_502_or_unreadable_needs_review(tmp_path):
    magnet = "magnet:?xt=urn:btih:" + "cd" * 20
    for idx, response in enumerate(
        (
            httpx.Response(502, text="Bad Gateway"),
            httpx.Response(200, text="<!DOCTYPE html><html>oops</html>"),
        )
    ):
        state = {"submit_response": response}
        store, engine, task, client = _quark_engine_with_http(tmp_path / f"submit-{idx}", state, magnet)
        try:
            engine.tick()
            row = store.task(task["id"])
            assert row["status"] == "needs_review"
            assert "提交超时结果待核对" in row["message"]
            assert state.get("submitted") == 1
            engine.tick()
            assert state.get("submitted") == 1
        finally:
            client.close()


def test_engine_quark_share_save_502_or_unreadable_needs_review(tmp_path):
    for idx, response in enumerate(
        (
            httpx.Response(502, text="Bad Gateway"),
            httpx.Response(200, text="not-json"),
        )
    ):
        state = {"share_save_response": response}
        store, engine, task, client = _quark_engine_with_http(tmp_path / f"share-{idx}", state, SHARE_URL)
        try:
            engine.tick()
            row = store.task(task["id"])
            assert row["status"] == "needs_review"
            assert "提交超时结果待核对" in row["message"]
            assert state.get("saved") == 1
            engine.tick()
            assert state.get("saved") == 1
        finally:
            client.close()


def test_engine_quark_submit_4xx_business_error_is_failed(tmp_path):
    magnet = "magnet:?xt=urn:btih:" + "cd" * 20
    state = {
        "submit_response": httpx.Response(400, json={"code": 32007, "message": "本月离线配额已用完"}),
    }
    store, engine, task, client = _quark_engine_with_http(tmp_path, state, magnet)
    try:
        engine.tick()
        row = store.task(task["id"])
        assert row["status"] == "failed"
        assert "配额" in row["message"]
        assert "提交超时" not in row["message"]
        assert state.get("submitted") == 1
    finally:
        client.close()


def test_engine_quark_submit_uncertain_keeps_needs_review_with_redacted_reason(tmp_path):
    magnet = "magnet:?xt=urn:btih:" + "cd" * 20
    state = {"submit_response": httpx.Response(502, text="Bad Gateway cookie=__pus=pus_secret_aaa")}
    store, engine, task, client = _quark_engine_with_http(tmp_path, state, magnet)
    try:
        engine.tick()
        row = store.task(task["id"])
        assert row["status"] == "needs_review"
        assert "提交超时结果待核对" in row["message"]
        assert "不会自动重复提交" in row["message"]
        assert "502" in row["message"] or "不可用" in row["message"] or "submit" in row["message"]
        assert "pus_secret_aaa" not in row["message"]
        assert QUARK_COOKIE not in row["message"]
        engine.tick()
        assert state.get("submitted") == 1
    finally:
        client.close()


def test_engine_quark_unfinished_parse_is_failed_not_timeout(tmp_path, monkeypatch):
    monkeypatch.setattr("cinebridge.quark.time.sleep", lambda _seconds: None)
    magnet = "magnet:?xt=urn:btih:" + "cd" * 20
    state = {
        "parse_response": httpx.Response(
            200,
            json={
                "code": 0,
                "data": {
                    "token": "early-token",
                    "finished": False,
                    "files": [{"file_no": 0, "file_name": "Dune.mkv"}],
                },
            },
        )
    }
    store, engine, task, client = _quark_engine_with_http(tmp_path, state, magnet)
    try:
        engine.tick()
        row = store.task(task["id"])
        assert row["status"] == "failed"
        assert "提交超时" not in row["message"]
        assert row["message"]
        assert state.get("submitted", 0) == 0
    finally:
        client.close()
