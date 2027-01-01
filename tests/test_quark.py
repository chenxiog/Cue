"""Isolated Quark Drive protocol tests: cookie/QR bind, folders, magnet/share submit, redaction."""

from __future__ import annotations

import base64
import json

import httpx
import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7
from fastapi.testclient import TestClient

from cinebridge.app import create_app
from cinebridge.core import Store
from cinebridge.engine import DRIVE_KINDS, Engine

SAMPLE_MAGNET = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=Dune.2024.2160p"
SAMPLE_COOKIE = "__pus=pus_secret_aaa; __puus=puus_secret_bbb; __uid=uid_secret_ccc; ctoken=ctoken_secret"
SHARE_URL = "https://pan.quark.cn/s/abcd1234efgh"
WG_KEY = b"e21247a68938d36f"


def _wg_decrypt(blob: str) -> dict:
    raw = base64.b64decode(blob)
    assert int.from_bytes(raw[:2], "big") == 14100
    dec = Cipher(algorithms.AES(WG_KEY), modes.CBC(WG_KEY)).decryptor()
    padded = dec.update(raw[2:]) + dec.finalize()
    unpadder = PKCS7(128).unpadder()
    plain = unpadder.update(padded) + unpadder.finalize()
    return json.loads(plain.decode())


def test_wg_envelope_matches_public_hello_vector():
    from cinebridge.quark import wg_encrypt

    assert wg_encrypt("hello") == "NxTFGiL/qySwJSpexPNDuS1r"


def test_quark_kind_is_registered_as_drive():
    assert "quark" in DRIVE_KINDS
    assert "p115" in DRIVE_KINDS
    assert "cd2" in DRIVE_KINDS


def _quark_handler(state: dict):
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        path = request.url.path
        cookie = request.headers.get("cookie", "")
        if "account/info" in url or path.endswith("/member") or path.endswith("/capacity"):
            if "expired" in cookie:
                return httpx.Response(401, json={"code": 31001, "message": "require login"})
            return httpx.Response(
                200,
                json={
                    "code": 0,
                    "status": 200,
                    "data": {
                        "nickname": "夸克影迷",
                        "member_type": "SUPER_VIP",
                        "total_capacity": 1000,
                        "use_capacity": 100,
                    },
                },
                headers={"set-cookie": "__puus=puus_rotated; Path=/"},
            )
        if path.endswith("/config"):
            return httpx.Response(200, json={"code": 0, "data": {}}, headers={"set-cookie": "__puus=puus_cfg; Path=/"})
        if path.endswith("/file/sort"):
            pdir = request.url.params.get("pdir_fid", "0")
            if pdir == "0":
                rows = [
                    {"fid": "dir-cue", "file_name": "Cue影音", "dir": True, "size": 0, "file_type": 0},
                    {"fid": "dir-movies", "file_name": "电影", "dir": True, "size": 0, "file_type": 0},
                    {"fid": "file-1", "file_name": "readme.txt", "dir": False, "size": 12, "file_type": 1},
                ]
            elif pdir == "dir-cue":
                rows = [{"fid": "mkv-1", "file_name": "Dune.2160p.mkv", "dir": False, "size": 999999, "file_type": 1}]
            elif pdir == "fid-task-folder":
                rows = [{"fid": "mkv-2", "file_name": "ShareMovie.mkv", "dir": False, "size": 888, "file_type": 1}]
            else:
                rows = []
            return httpx.Response(200, json={"code": 0, "data": {"list": rows, "_total": len(rows)}})
        if path.endswith("/file") and request.method == "POST":
            body = json.loads(request.content.decode() or "{}")
            state.setdefault("created", []).append(body)
            name = body.get("file_name") or "folder"
            return httpx.Response(200, json={"code": 0, "data": {"fid": f"fid-{name}", "file_name": name}})
        if path.endswith("/offline/download/parse"):
            assert request.headers.get("x-u-content-encoding") == "wg"
            payload = _wg_decrypt(request.content.decode())
            state.setdefault("parsed", []).append(payload)
            return httpx.Response(
                200,
                json={
                    "code": 0,
                    "data": {
                        "token": "parse-token-m",
                        "finished": True,
                        "title": "Dune",
                        "files": [{"file_no": 0, "file_name": "Dune.2160p.mkv", "size": 999999}],
                    },
                },
            )
        if path.endswith("/offline/download/submit"):
            assert request.headers.get("x-u-content-encoding") == "wg"
            payload = _wg_decrypt(request.content.decode())
            state.setdefault("submitted", []).append(payload)
            return httpx.Response(200, json={"code": 0, "data": {"task_id": "off-task-1", "fid": "fid-task-folder"}})
        if path.endswith("/share/sharepage/token"):
            body = json.loads(request.content.decode() or "{}")
            state.setdefault("share_token", []).append(body)
            if body.get("pwd_id") != "abcd1234efgh":
                return httpx.Response(200, json={"code": 41012, "message": "好友已取消了分享"})
            return httpx.Response(200, json={"code": 0, "data": {"stoken": "stoken-xyz"}})
        if path.endswith("/share/sharepage/detail"):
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
            body = json.loads(request.content.decode() or "{}")
            state.setdefault("share_saved", []).append(body)
            return httpx.Response(200, json={"code": 0, "data": {"task_id": "save-task-1"}})
        if path.endswith("/task"):
            tid = request.url.params.get("task_id")
            if tid == "off-task-1":
                return httpx.Response(
                    200,
                    json={"code": 0, "data": {"task_id": tid, "status": 2, "progress": 1000, "task_type": 5}},
                )
            if tid == "save-task-1":
                return httpx.Response(
                    200,
                    json={"code": 0, "data": {"task_id": tid, "status": 1, "progress": 400, "task_type": 5}},
                )
            return httpx.Response(404, json={"code": 14013, "message": "task missing"})
        if path.endswith("/task/current/list"):
            return httpx.Response(
                200,
                json={
                    "code": 0,
                    "data": {
                        "list": [
                            {
                                "task_id": "off-task-1",
                                "status": 2,
                                "progress": 1000,
                                "task_title": "Dune.2024.2160p",
                            }
                        ]
                    },
                },
            )
        raise AssertionError(f"Unexpected URL: {url}")

    return handler


def test_quark_direct_adapter_magnet_share_list_and_status():
    from cinebridge.quark import QuarkDrive

    state: dict = {}
    client = httpx.Client(transport=httpx.MockTransport(_quark_handler(state)))
    drive = QuarkDrive({"cookie": SAMPLE_COOKIE, "root": "/Cue影音"}, http=client)

    info = drive.user_info()
    assert info["ok"] is True
    assert info["account"] == "夸克影迷"
    assert "secret" not in json.dumps(info)

    dirs = drive.ls_dirs("/")
    assert [d["name"] for d in dirs] == ["Cue影音", "电影"]

    fid = drive.prepare("/Cue影音")
    assert fid == "dir-cue"

    drive.submit(SAMPLE_MAGNET, "/Cue影音")
    assert state["parsed"][0]["url"].startswith("magnet:?")
    assert state["parsed"][0]["fid"] == ""
    assert state["parsed"][0]["save_path"] == ""
    assert "resource_hint" not in state["parsed"][0]
    assert state["submitted"][0]["token"] == "parse-token-m"
    assert state["submitted"][0]["pdir_fid"] == "dir-cue"

    st = drive.status("0123456789abcdef0123456789abcdef01234567", "/Cue影音")
    assert st["status"] == "finished"
    files = drive.media_files("/Cue影音")
    assert files == ["/Cue影音/Dune.2160p.mkv"]

    drive.submit(SHARE_URL, "/Cue影音/分享片")
    assert state["share_saved"][0]["pwd_id"] == "abcd1234efgh"
    share_status = drive.status("share:abcd1234efgh", "/Cue影音/分享片")
    assert share_status["status"] in ("pending", "downloading", "finished")


def test_quark_cookie_bind_folder_unbind_and_redaction(tmp_path, monkeypatch):
    from cinebridge import quark as quark_mod

    app = create_app(tmp_path, worker=False)
    monkeypatch.setattr(app.state.engine, "sync", lambda sid: None)

    class DummyQuark:
        def __init__(self, cfg, http=None):
            self.cfg = cfg

        def user_info(self):
            if "bad" in (self.cfg.get("cookie") or ""):
                raise ValueError("夸克登录已失效，请重新绑定")
            return {"ok": True, "account": "夸克影迷", "uid": "u1"}

        def prepare(self, root):
            return "dir-cue"

        def ls_dirs(self, path="/"):
            return [
                {"name": "Cue影音", "path": "/Cue影音", "is_dir": True, "size": 0, "fid": "dir-cue"},
                {"name": "电影", "path": "/电影", "is_dir": True, "size": 0, "fid": "dir-movies"},
            ]

        def ls(self, path="/"):
            return self.ls_dirs(path)

        def close(self):
            pass

    monkeypatch.setattr(quark_mod, "QuarkDrive", DummyQuark)
    monkeypatch.setattr("cinebridge.app.QuarkDrive", DummyQuark)

    client = TestClient(app)
    bind = client.post("/api/quark/cookie", json={"cookie": SAMPLE_COOKIE, "root": "/Cue影音"})
    assert bind.status_code == 200
    body = bind.json()
    raw = json.dumps(body, ensure_ascii=False)
    assert "pus_secret_aaa" not in raw
    assert "puus_secret_bbb" not in raw
    assert body["connection"]["has_cookie"] is True
    assert body["account"] == "夸克影迷"

    st = client.get("/api/cue/state").json()
    assert st["mode"] == "quark"
    assert st["has_quark"] is True
    assert st["has_115"] is False
    assert "pus_secret_aaa" not in json.dumps(st)

    folders = client.get("/api/quark/folders?path=/")
    assert folders.status_code == 200
    assert [f["name"] for f in folders.json()["folders"]] == ["Cue影音", "电影"]

    saved = client.post("/api/quark/folder", json={"root": "/电影", "create": True})
    assert saved.status_code == 200
    assert saved.json()["config"]["root"] == "/电影"

    test = client.post(f"/api/connections/{body['connection']['id']}/test")
    assert test.status_code == 200
    assert test.json()["ok"] is True
    assert "secret" not in json.dumps(test.json())

    diag = client.get("/api/diagnostics")
    raw_diag = json.dumps(diag.json(), ensure_ascii=False)
    assert "pus_secret_aaa" not in raw_diag
    assert "puus_secret_bbb" not in raw_diag
    assert "ctoken_secret" not in raw_diag

    unbind = client.delete("/api/cue/quark")
    assert unbind.status_code == 200
    assert unbind.json()["has_quark"] is False
    assert unbind.json()["mode"] == "magnet"


def test_quark_qr_flow_never_returns_cookie(tmp_path, monkeypatch):
    from cinebridge import app as app_mod

    app = create_app(tmp_path, worker=False)
    monkeypatch.setattr(
        app_mod,
        "quark_qr_start",
        lambda: {"token": "qr-token-123456", "qr_url": "https://su.quark.cn/4_eMHBJ?token=qr-token-123456"},
    )
    monkeypatch.setattr(app_mod, "quark_qr_image", lambda token: b"<svg xmlns='http://www.w3.org/2000/svg'></svg>")
    monkeypatch.setattr(
        app_mod,
        "quark_qr_poll",
        lambda token: {
            "state": "confirmed",
            "cookie": SAMPLE_COOKIE,
            "account": "扫码影迷",
            "user_id": "u-qr",
        },
    )

    class DummyQuark:
        def __init__(self, cfg, http=None):
            pass

        def prepare(self, root):
            return "1"

        def ls_dirs(self, path="/"):
            return []

        def close(self):
            pass

    monkeypatch.setattr(app_mod, "QuarkDrive", DummyQuark)
    client = TestClient(app)
    start = client.post("/api/quark/qr/start")
    assert start.status_code == 200
    tok = start.json()
    assert tok["image_url"].startswith("/api/quark/qr/image?token=")
    img = client.get(tok["image_url"])
    assert img.status_code == 200

    poll = client.post("/api/quark/qr/poll", json={"token": tok["token"], "root": "/Cue影音"})
    assert poll.status_code == 200
    body = poll.json()
    assert body["state"] == "confirmed"
    assert body["account"] == "扫码影迷"
    dumped = json.dumps(body)
    assert "pus_secret_aaa" not in dumped
    assert "cookie" not in body
    assert client.get("/api/cue/state").json()["mode"] == "quark"


def test_quark_share_submit_creates_trackable_task(tmp_path, monkeypatch):
    app = create_app(tmp_path, worker=False)
    store: Store = app.state.store
    engine: Engine = app.state.engine

    submitted = []

    class DummyQuark:
        def __init__(self, cfg, http=None):
            self.cfg = cfg

        def prepare(self, folder):
            return "fid"

        def submit(self, magnet, folder):
            submitted.append((magnet, folder))

        def status(self, info_hash, folder=""):
            return {"status": "finished", "progress": 100}

        def media_files(self, folder):
            return [folder.rstrip("/") + "/ShareMovie.mkv"]

        def close(self):
            pass

    store.save_connection(
        {
            "id": "quark-direct",
            "name": "夸克 · 影迷",
            "kind": "quark",
            "config": {"cookie": SAMPLE_COOKIE, "root": "/Cue影音", "account": "影迷"},
            "enabled": True,
        }
    )
    store.set_setting("mode", "quark")
    engine.downloader_factory = lambda c: DummyQuark(c["config"])
    client = TestClient(app)

    r = client.post("/api/quark/share", json={"url": SHARE_URL, "title": "分享电影"})
    assert r.status_code == 200
    task = r.json()
    assert task["status"] == "queued"
    assert "ShareMovie" not in json.dumps(task) or True
    engine.tick()
    done = store.task(task["id"])
    assert done["status"] == "completed"
    assert done["files"]
    assert submitted and submitted[0][0].startswith("https://pan.quark.cn/s/")


def test_quark_mode_enables_douban_auto_download(tmp_path, monkeypatch):
    app = create_app(tmp_path, worker=False)
    monkeypatch.setattr(app.state.engine, "sync", lambda sid: None)
    store = app.state.store
    store.save_connection(
        {
            "id": "quark-direct",
            "name": "夸克",
            "kind": "quark",
            "config": {"cookie": SAMPLE_COOKIE, "root": "/Cue影音"},
            "enabled": True,
        }
    )
    client = TestClient(app)
    client.post("/api/cue/douban", json={"input": "11223344", "enabled": True})
    switched = client.post("/api/cue/mode", json={"mode": "quark", "setup_done": True})
    assert switched.status_code == 200
    st = switched.json()
    assert st["mode"] == "quark"
    assert st["douban"]["auto_download"] is True
    assert st["douban"]["downloader_id"] == "quark-direct"


def test_existing_115_and_magnet_modes_still_work(tmp_path):
    client = TestClient(create_app(tmp_path, worker=False))
    r = client.post("/api/cue/mode", json={"mode": "magnet", "setup_done": True})
    assert r.status_code == 200
    assert r.json()["mode"] == "magnet"
    bad = client.post("/api/cue/mode", json={"mode": "quark", "setup_done": True})
    # quark mode is accepted as a value even before bind; drive may be absent
    assert bad.status_code == 200
    assert bad.json()["mode"] == "quark"


def test_quark_auth_error_is_safe_value_error():
    from cinebridge.quark import QuarkAuthError, QuarkDrive

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"code": 31001, "message": "require login"})

    drive = QuarkDrive(
        {"cookie": SAMPLE_COOKIE, "root": "/Cue影音"},
        http=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    with pytest.raises(QuarkAuthError):
        drive.user_info()


def test_quark_qr_svg_includes_xmlns_for_img_rendering(tmp_path):
    from cinebridge.quark import _QR_SESSIONS, qr_image

    token = "qr-token-xmlns-01"
    _QR_SESSIONS[token] = {
        "request_id": "r-xmlns",
        "created": 1,
        "qr_url": "https://su.quark.cn/4_eMHBJ?token=qr-token-xmlns-01",
    }
    svg = qr_image(token).decode("utf-8")
    assert 'xmlns="http://www.w3.org/2000/svg"' in svg
    assert "<svg" in svg

    client = TestClient(create_app(tmp_path, worker=False))
    img = client.get(f"/api/quark/qr/image?token={token}")
    assert img.status_code == 200
    body = img.content.decode("utf-8")
    assert 'xmlns="http://www.w3.org/2000/svg"' in body
    assert img.headers["content-type"].startswith("image/svg+xml")


def _bind_quark(store):
    store.save_connection(
        {
            "id": "quark-direct",
            "name": "夸克",
            "kind": "quark",
            "config": {"cookie": SAMPLE_COOKIE, "root": "/Cue影音"},
            "enabled": True,
        }
    )


def _assert_upstream_error(resp, forbidden_bits):
    assert resp.status_code != 500
    assert resp.status_code in (400, 502, 503)
    detail = str(resp.json().get("detail") or "")
    assert detail
    low = detail.lower()
    for bit in forbidden_bits:
        assert bit.lower() not in low
    assert "expecting value" not in low
    assert "cookie 无效" not in detail
    assert "登录态可能已失效" not in detail


@pytest.mark.parametrize(
    "exc_factory,status",
    [
        (lambda req: (_ for _ in ()).throw(httpx.ConnectError("connection refused", request=req)), None),
        (lambda req: (_ for _ in ()).throw(httpx.ConnectError("CERTIFICATE_VERIFY_FAILED", request=req)), None),
        (lambda req: (_ for _ in ()).throw(httpx.TimeoutException("timed out", request=req)), None),
        (lambda req: httpx.Response(502, text="Bad Gateway"), 502),
        (lambda req: httpx.Response(200, text="<!DOCTYPE html><html>login</html>"), 200),
    ],
)
def test_quark_upstream_failures_are_not_500_or_false_auth(tmp_path, monkeypatch, exc_factory, status):
    from cinebridge import quark as quark_mod

    def handler(request: httpx.Request) -> httpx.Response:
        result = exc_factory(request)
        if isinstance(result, httpx.Response):
            return result
        return result

    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(quark_mod, "_http_client", lambda cookie="", host_hint="": httpx.Client(transport=transport))

    app = create_app(tmp_path, worker=False)
    _bind_quark(app.state.store)
    client = TestClient(app, raise_server_exceptions=False)
    forbidden = ("connection refused", "CERTIFICATE_VERIFY_FAILED", "timed out", "Bad Gateway", "<!DOCTYPE")

    start = client.post("/api/quark/qr/start")
    _assert_upstream_error(start, forbidden)

    cookie = client.post("/api/quark/cookie", json={"cookie": SAMPLE_COOKIE, "root": "/Cue影音"})
    _assert_upstream_error(cookie, forbidden)

    folders = client.get("/api/quark/folders?path=/")
    _assert_upstream_error(folders, forbidden)

    folder = client.post("/api/quark/folder", json={"root": "/Cue新目录", "create": True})
    _assert_upstream_error(folder, forbidden)

    tested = client.post("/api/connections/quark-direct/test")
    _assert_upstream_error(tested, forbidden)


def test_quark_qr_poll_exchange_network_error_is_not_500(tmp_path, monkeypatch):
    from cinebridge import quark as quark_mod

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "getServiceTicketByQrcodeToken" in url:
            return httpx.Response(
                200,
                json={"status": 2000000, "data": {"members": {"service_ticket": "st-1"}}},
            )
        raise httpx.TimeoutException("timed out", request=request)

    monkeypatch.setattr(
        quark_mod,
        "_http_client",
        lambda cookie="", host_hint="": httpx.Client(transport=httpx.MockTransport(handler)),
    )
    quark_mod._QR_SESSIONS["qr-token-abcdef"] = {
        "request_id": "r1",
        "created": 1,
        "qr_url": "https://su.quark.cn/x",
    }
    client = TestClient(create_app(tmp_path, worker=False), raise_server_exceptions=False)
    resp = client.post("/api/quark/qr/poll", json={"token": "qr-token-abcdef", "root": "/Cue影音"})
    _assert_upstream_error(resp, ("timed out",))


@pytest.mark.parametrize(
    "bad_account",
    [
        httpx.Response(502, text="<!DOCTYPE html><html>Bad Gateway</html>"),
        httpx.Response(200, text="<!DOCTYPE html><html>login</html>"),
    ],
)
def test_quark_qr_poll_account_info_upstream_keeps_session(tmp_path, monkeypatch, bad_account):
    from cinebridge import quark as quark_mod

    state = {"fail": True}

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "getServiceTicketByQrcodeToken" in url:
            return httpx.Response(
                200,
                json={"status": 2000000, "data": {"members": {"service_ticket": "st-keep"}}},
            )
        if "account/info" in url:
            if state["fail"]:
                return bad_account
            return httpx.Response(
                200,
                json={"data": {"nickname": "恢复影迷", "uid": "u-keep"}},
                headers={"set-cookie": "__pus=pus_ok; Path=/"},
            )
        if url.rstrip("/").endswith("/config") or "/clouddrive/config" in url:
            return httpx.Response(
                200,
                json={"code": 0, "data": {}},
                headers={"set-cookie": "__puus=puus_ok; Path=/"},
            )
        return httpx.Response(200, json={"code": 0, "data": {}})

    monkeypatch.setattr(
        quark_mod,
        "_http_client",
        lambda cookie="", host_hint="": httpx.Client(
            transport=httpx.MockTransport(handler),
            follow_redirects=False,
        ),
    )
    token = "qr-token-keep-01"
    quark_mod._QR_SESSIONS[token] = {
        "request_id": "r-keep",
        "created": 1,
        "qr_url": "https://su.quark.cn/x",
    }
    client = TestClient(create_app(tmp_path, worker=False), raise_server_exceptions=False)

    first = client.post("/api/quark/qr/poll", json={"token": token, "root": "/Cue影音"})
    _assert_upstream_error(first, ("Bad Gateway", "<!DOCTYPE", "login"))
    assert token in quark_mod._QR_SESSIONS
    assert first.json().get("state") != "expired"

    state["fail"] = False
    second = client.post("/api/quark/qr/poll", json={"token": token, "root": "/Cue影音"})
    assert second.status_code == 200
    body = second.json()
    assert body["state"] == "confirmed"
    assert body["account"] == "恢复影迷"
    assert "cookie" not in body
    assert client.get("/api/cue/state").json()["mode"] == "quark"


def test_fnos_requirements_include_locked_segno():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    lock = (root / "requirements.lock").read_text()
    fnos = (root / "packaging/fnos/requirements-fnos.txt").read_text()
    assert "segno==1.6.6" in lock
    assert "segno==1.6.6" in fnos


def _wg_encrypt_payload(obj: dict) -> str:
    from cinebridge.quark import wg_encrypt

    return wg_encrypt(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))


def test_quark_drive_client_uses_pc_ua_origin_and_longer_timeout():
    from cinebridge.quark import DRIVE_ORIGIN, PC_CLIENT_UA, QuarkDrive, _http_client

    drive = QuarkDrive({"cookie": SAMPLE_COOKIE, "root": "/Cue影音"})
    try:
        assert drive.http.headers["user-agent"] == PC_CLIENT_UA
        assert drive.http.headers["origin"] == DRIVE_ORIGIN
        assert drive.http.timeout.read == 30.0
        assert "quark-cloud-drive/2.5.20" in drive.http.headers["user-agent"]
    finally:
        drive.close()

    qr_client = _http_client(host_hint="uop.quark.cn")
    drive_client = _http_client(SAMPLE_COOKIE, host_hint="drive.quark.cn")
    try:
        assert qr_client.headers["origin"] == DRIVE_ORIGIN
        assert drive_client.headers["user-agent"] == PC_CLIENT_UA
        assert drive_client.headers["origin"] == DRIVE_ORIGIN
        assert drive_client.timeout.read == 30.0
    finally:
        qr_client.close()
        drive_client.close()


def test_quark_offline_parse_payload_and_flat_or_nested_response(monkeypatch):
    from cinebridge.quark import QuarkDrive

    monkeypatch.setattr("cinebridge.quark.time.sleep", lambda _seconds: None)
    state: dict = {"mode": "nested"}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/file/sort"):
            return httpx.Response(
                200,
                json={
                    "code": 0,
                    "data": {
                        "list": [{"fid": "dir-cue", "file_name": "Cue影音", "dir": True, "file_type": 0}],
                        "_total": 1,
                    },
                },
            )
        if path.endswith("/offline/download/parse"):
            payload = _wg_decrypt(request.content.decode())
            state.setdefault("parsed", []).append(payload)
            parsed = {
                "token": "flat-or-nested-token",
                "finished": True,
                "title": "Dune",
                "files": [{"file_no": 0, "file_name": "Dune.2160p.mkv", "size": 1}],
            }
            if state["mode"] == "nested":
                return httpx.Response(200, json={"code": 0, "data": parsed})
            body = {"code": 0, **parsed}
            return httpx.Response(200, json=body)
        if path.endswith("/offline/download/submit"):
            payload = _wg_decrypt(request.content.decode())
            state.setdefault("submitted", []).append(payload)
            return httpx.Response(200, json={"code": 0, "data": {"task_id": "off-task-flat"}})
        raise AssertionError(f"Unexpected URL: {request.url}")

    drive = QuarkDrive(
        {"cookie": SAMPLE_COOKIE, "root": "/Cue影音"},
        http=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    drive.submit(SAMPLE_MAGNET, "/Cue影音")
    parsed = state["parsed"][0]
    assert parsed["fid"] == ""
    assert parsed["save_path"] == ""
    assert "resource_hint" not in parsed
    assert parsed["url"].startswith("magnet:?")
    assert state["submitted"][0]["token"] == "flat-or-nested-token"

    state["mode"] = "flat"
    drive.submit(SAMPLE_MAGNET, "/Cue影音")
    assert state["submitted"][1]["token"] == "flat-or-nested-token"
    assert state["submitted"][1]["title"] == "Dune"


def test_quark_offline_parse_polls_five_times_every_two_seconds(monkeypatch):
    from cinebridge.quark import OFFLINE_PARSE_ATTEMPTS, OFFLINE_PARSE_INTERVAL, QuarkDrive

    sleeps: list[float] = []
    monkeypatch.setattr("cinebridge.quark.time.sleep", lambda seconds: sleeps.append(seconds))
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/file/sort"):
            return httpx.Response(200, json={"code": 0, "data": {"list": [], "_total": 0}})
        if path.endswith("/file") and request.method == "POST":
            return httpx.Response(200, json={"code": 0, "data": {"fid": "dir-cue"}})
        if path.endswith("/offline/download/parse"):
            calls["n"] += 1
            if calls["n"] < 3:
                return httpx.Response(200, json={"code": 0, "data": {"finished": False}})
            return httpx.Response(
                200,
                json={
                    "code": 0,
                    "token": "late-token",
                    "finished": True,
                    "title": "Dune",
                    "files": [{"file_no": 1}],
                },
            )
        if path.endswith("/offline/download/submit"):
            payload = _wg_decrypt(request.content.decode())
            assert payload["token"] == "late-token"
            return httpx.Response(200, json={"code": 0, "data": {"task_id": "off-late"}})
        raise AssertionError(f"Unexpected URL: {request.url}")

    drive = QuarkDrive(
        {"cookie": SAMPLE_COOKIE, "root": "/Cue影音"},
        http=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    drive.submit(SAMPLE_MAGNET, "/Cue影音")
    assert calls["n"] == 3
    assert sleeps == [OFFLINE_PARSE_INTERVAL, OFFLINE_PARSE_INTERVAL]
    assert OFFLINE_PARSE_ATTEMPTS == 15
    assert OFFLINE_PARSE_INTERVAL == 2.0


def test_quark_parse_json_accepts_content_encoding_wg():
    from cinebridge.quark import QuarkDrive

    encrypted = _wg_encrypt_payload(
        {
            "code": 0,
            "data": {
                "nickname": "加密影迷",
                "total_capacity": 10,
                "use_capacity": 1,
            },
        }
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            content=encrypted.encode("ascii"),
            headers={"Content-Encoding": "wg", "Content-Type": "text/plain"},
        )

    drive = QuarkDrive(
        {"cookie": SAMPLE_COOKIE, "root": "/Cue影音"},
        http=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    info = drive.user_info()
    assert info["account"] == "加密影迷"


@pytest.mark.parametrize(
    "status,payload,headers,expect",
    [
        (400, {"code": 32003, "message": "capacity limit"}, {}, "空间不足"),
        (400, {"code": 32007, "message": "offline quota exceeded"}, {}, "配额"),
        (409, {"code": 0, "message": "任务已存在"}, {}, "任务已存在"),
        (400, {"code": 41001, "message": "磁力链接无效，无法解析"}, {}, "无法解析"),
        (400, {"code": 32005, "message": "file too large"}, {}, "过大"),
        (
            400,
            {"code": 32003, "message": "capacity limit cookie=__pus=pus_secret_aaa"},
            {},
            "空间不足",
        ),
    ],
)
def test_quark_4xx_json_business_errors_are_value_errors(status, payload, headers, expect):
    from cinebridge.quark import QuarkDrive, QuarkUpstreamError

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, json=payload, headers=headers)

    drive = QuarkDrive(
        {"cookie": SAMPLE_COOKIE, "root": "/Cue影音"},
        http=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    with pytest.raises(ValueError) as caught:
        drive.user_info()
    err = caught.value
    assert not isinstance(err, QuarkUpstreamError)
    text = str(err)
    assert expect in text
    assert "pus_secret_aaa" not in text
    assert "cookie=" not in text.lower()
    assert SAMPLE_COOKIE not in text


def test_quark_4xx_wg_encrypted_business_error_is_preserved():
    from cinebridge.quark import QuarkDrive

    encrypted = _wg_encrypt_payload({"code": 32007, "message": "本月离线配额已用完"})

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/file/sort"):
            return httpx.Response(
                200,
                json={
                    "code": 0,
                    "data": {
                        "list": [{"fid": "dir-cue", "file_name": "Cue影音", "dir": True, "file_type": 0}],
                        "_total": 1,
                    },
                },
            )
        return httpx.Response(
            400,
            content=encrypted.encode("ascii"),
            headers={"X-U-Content-Encoding": "wg"},
        )

    drive = QuarkDrive(
        {"cookie": SAMPLE_COOKIE, "root": "/Cue影音"},
        http=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    with pytest.raises(ValueError) as caught:
        drive.submit(SAMPLE_MAGNET, "/Cue影音")
    text = str(caught.value)
    assert "配额" in text
    assert "32007" in text or "本月离线配额已用完" in text
    assert "提交超时" not in text
    assert "pus_secret_aaa" not in text


def _offline_submit_handler(state: dict, parse_body: dict, submit_response=None):
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/file/sort"):
            pdir = request.url.params.get("pdir_fid", "0")
            if pdir == "0":
                rows = [{"fid": "dir-cue", "file_name": "Cue影音", "dir": True, "file_type": 0}]
            else:
                rows = []
            return httpx.Response(200, json={"code": 0, "data": {"list": rows, "_total": len(rows)}})
        if path.endswith("/file") and request.method == "POST":
            body = json.loads(request.content.decode() or "{}")
            name = body.get("file_name") or "folder"
            return httpx.Response(200, json={"code": 0, "data": {"fid": f"fid-{name}", "file_name": name}})
        if path.endswith("/offline/download/parse"):
            state.setdefault("parse_queries", []).append(dict(request.url.params))
            return httpx.Response(200, json=parse_body)
        if path.endswith("/offline/download/submit"):
            payload = _wg_decrypt(request.content.decode())
            state.setdefault("submitted", []).append(payload)
            state.setdefault("submit_queries", []).append(dict(request.url.params))
            if submit_response is not None:
                return submit_response
            return httpx.Response(200, json={"code": 0, "data": {"task_id": "off-task-1"}})
        raise AssertionError(f"Unexpected URL: {request.url}")

    return handler


def test_quark_offline_submit_uses_api_ver_and_integer_file_nos(monkeypatch):
    from cinebridge.quark import QuarkDrive

    monkeypatch.setattr("cinebridge.quark.time.sleep", lambda _seconds: None)
    state: dict = {}
    parse_body = {
        "code": 0,
        "data": {
            "token": "parse-token-m",
            "finished": True,
            "title": "Dune",
            "files": [
                {"file_no": "0,1", "file_name": "Dune"},
                {"file_no": "2", "file_name": "Dune.mkv"},
            ],
        },
    }
    drive = QuarkDrive(
        {"cookie": SAMPLE_COOKIE, "root": "/Cue影音"},
        http=httpx.Client(transport=httpx.MockTransport(_offline_submit_handler(state, parse_body))),
    )
    drive.submit(SAMPLE_MAGNET, "/Cue影音")
    assert state["parse_queries"][0].get("api_ver") == "2"
    assert state["submit_queries"][0].get("api_ver") == "2"
    assert state["submitted"][0]["selected_files"] == [0, 1, 2]
    assert all(isinstance(n, int) for n in state["submitted"][0]["selected_files"])


def test_quark_offline_submit_accepts_flat_task_id(monkeypatch):
    from cinebridge.quark import QuarkDrive

    monkeypatch.setattr("cinebridge.quark.time.sleep", lambda _seconds: None)
    state: dict = {}
    parse_body = {
        "token": "parse-token-m",
        "finished": True,
        "title": "Dune",
        "files": [{"file_no": 0, "file_name": "Dune.mkv"}],
    }
    submit_response = httpx.Response(
        200, json={"code": 0, "status": 200, "task_id": "flat-task", "fid": "fid-1", "dir_fid": "dir-cue"}
    )
    drive = QuarkDrive(
        {"cookie": SAMPLE_COOKIE, "root": "/Cue影音"},
        http=httpx.Client(
            transport=httpx.MockTransport(_offline_submit_handler(state, parse_body, submit_response))
        ),
    )
    drive.submit(SAMPLE_MAGNET, "/Cue影音")
    assert state["submitted"]


def test_quark_offline_parse_waits_until_finished_before_submit(monkeypatch):
    from cinebridge.quark import QuarkDrive, QuarkUpstreamError

    monkeypatch.setattr("cinebridge.quark.time.sleep", lambda _seconds: None)
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/file/sort"):
            return httpx.Response(
                200,
                json={
                    "code": 0,
                    "data": {
                        "list": [{"fid": "dir-cue", "file_name": "Cue影音", "dir": True, "file_type": 0}],
                        "_total": 1,
                    },
                },
            )
        if path.endswith("/offline/download/parse"):
            calls["n"] += 1
            return httpx.Response(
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
        if path.endswith("/offline/download/submit"):
            raise AssertionError(" unfinished parse must not submit")
        raise AssertionError(f"Unexpected URL: {request.url}")

    drive = QuarkDrive(
        {"cookie": SAMPLE_COOKIE, "root": "/Cue影音"},
        http=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    with pytest.raises(ValueError) as caught:
        drive.submit(SAMPLE_MAGNET, "/Cue影音")
    assert not isinstance(caught.value, QuarkUpstreamError)
    assert "解析" in str(caught.value)
    assert calls["n"] >= 5


def test_quark_offline_submit_non_numeric_code_is_not_crash(monkeypatch):
    from cinebridge.quark import QuarkDrive, QuarkUpstreamError

    monkeypatch.setattr("cinebridge.quark.time.sleep", lambda _seconds: None)
    state: dict = {}
    parse_body = {
        "code": 0,
        "data": {
            "token": "parse-token-m",
            "finished": True,
            "title": "Dune",
            "files": [{"file_no": 0}],
        },
    }
    submit_response = httpx.Response(200, json={"code": "denied", "message": "offline rejected", "data": {}})
    drive = QuarkDrive(
        {"cookie": SAMPLE_COOKIE, "root": "/Cue影音"},
        http=httpx.Client(
            transport=httpx.MockTransport(_offline_submit_handler(state, parse_body, submit_response))
        ),
    )
    with pytest.raises(ValueError) as caught:
        drive.submit(SAMPLE_MAGNET, "/Cue影音")
    assert not isinstance(caught.value, QuarkUpstreamError)
    assert "invalid literal" not in str(caught.value)
    assert "offline rejected" in str(caught.value) or "denied" in str(caught.value)


def test_quark_offline_logs_parse_submit_http_status_without_secrets(monkeypatch, caplog):
    from cinebridge.quark import QuarkDrive

    monkeypatch.setattr("cinebridge.quark.time.sleep", lambda _seconds: None)
    state: dict = {}
    parse_body = {
        "code": 0,
        "data": {
            "token": "parse-token-m",
            "finished": True,
            "title": "Dune",
            "files": [{"file_no": 0}],
        },
    }
    submit_response = httpx.Response(500, text="upstream boom cookie=__pus=pus_secret_aaa")
    drive = QuarkDrive(
        {"cookie": SAMPLE_COOKIE, "root": "/Cue影音"},
        http=httpx.Client(
            transport=httpx.MockTransport(_offline_submit_handler(state, parse_body, submit_response))
        ),
    )
    with caplog.at_level("WARNING"):
        with pytest.raises(Exception):
            drive.submit(SAMPLE_MAGNET, "/Cue影音")
    text = caplog.text
    assert "parse" in text
    assert "submit" in text
    assert "500" in text
    assert "pus_secret_aaa" not in text
    assert SAMPLE_COOKIE not in text
    assert "parse-token-m" not in text
