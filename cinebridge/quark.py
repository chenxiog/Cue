"""Quark Drive adapter: QR/cookie login, folder browsing, magnet offline, and share save.

Quark web APIs are unofficial. Cookie sessions, share transfer, and the wg-encrypted
offline parse/submit envelope are implemented from publicly documented request shapes.
Credentials are never logged.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import logging
import posixpath
import re
import time
import uuid
from urllib.parse import parse_qs, quote, urlsplit

import httpx

from .connectors import _TLS_CTX, _classify_resolved_ip, _discover_system_http_proxy
from .core import normalize_cloud_path, normalize_magnet

WG_SECURE_NO = 14100
WG_KEY = b"e21247a68938d36f"
DRIVE_BASE = "https://drive.quark.cn/1/clouddrive"
SHARE_BASE = "https://drive.quark.cn/1/clouddrive"
QR_TOKEN_URL = "https://uop.quark.cn/cas/ajax/getTokenForQrcodeLogin"
QR_TICKET_URL = "https://uop.quark.cn/cas/ajax/getServiceTicketByQrcodeToken"
QR_SCAN_URL = "https://su.quark.cn/4_eMHBJ"
ACCOUNT_INFO_URL = "https://pan.quark.cn/account/info"
BROWSER_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
PC_CLIENT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "quark-cloud-drive/2.5.20 Chrome/100.0.4896.160 Electron/18.3.5.4-b478491100 "
    "Safari/537.36 Channel/pckk_other_ch"
)
DRIVE_ORIGIN = "https://pan.quark.cn"
OFFLINE_PARSE_ATTEMPTS = 15
OFFLINE_PARSE_INTERVAL = 2.0
_LOG = logging.getLogger("cinebridge.quark")
_COOKIE_LEAK_RE = re.compile(
    r"(?:cookie\s*[:=]\s*\S+|(?:__pus|__puus|__uid|__kps|ctoken)\s*=\s*[^;\s]+)",
    re.I,
)
_BUSINESS_CODE_HINTS = {
    32003: "夸克网盘空间不足，请清理空间后重试",
    32004: "夸克网盘空间不足，请清理空间后重试",
    32005: "夸克离线文件过大，请更换资源后重试",
    32007: "夸克离线任务已存在或本月离线配额不足",
    41007: "夸克分享链接无效或已失效",
    41008: "夸克分享链接无效或已失效",
    41012: "夸克分享链接无效或已失效",
}
MEDIA_EXTS = {
    ".mkv", ".mp4", ".avi", ".mov", ".m4v", ".ts", ".m2ts", ".iso", ".wmv", ".flv", ".webm", ".rmvb"
}
_AUTH_CODES = {31001, 31004, 43004, 20002}
_SHARE_RE = re.compile(
    r"(?:https?://)?(?:pan|drive)\.quark\.cn/s/([A-Za-z0-9_-]{4,64})",
    re.I,
)
_QR_SESSIONS: dict[str, dict] = {}
_TASK_IDS: dict[tuple[str, str], str] = {}


class QuarkAuthError(ValueError):
    """Raised when the Quark cookie/session is missing, invalid, or expired."""


class QuarkUpstreamError(Exception):
    """Raised when Quark is unreachable, times out, or returns a non-JSON/5xx response."""

    def __init__(
        self,
        message: str,
        status_code: int = 502,
        result_uncertain: bool = False,
        http_status: int | None = None,
        stage: str = "",
    ):
        super().__init__(message)
        self.status_code = status_code
        self.result_uncertain = bool(result_uncertain)
        self.http_status = http_status
        self.stage = stage or ""


def mark_quark_submit_uncertain(exc: QuarkUpstreamError) -> QuarkUpstreamError:
    """Mark a write-stage upstream error as possibly already accepted by Quark."""
    marked = QuarkUpstreamError(
        str(exc),
        int(getattr(exc, "status_code", 502) or 502),
        result_uncertain=True,
        http_status=getattr(exc, "http_status", None),
        stage=getattr(exc, "stage", "") or "submit",
    )
    return marked


def _upstream_from_exc(exc: BaseException) -> QuarkUpstreamError:
    if isinstance(exc, httpx.TimeoutException):
        return QuarkUpstreamError("夸克服务请求超时，请稍后重试", 503)
    return QuarkUpstreamError("暂时无法连接夸克服务，请检查网络后重试", 502)


def _http_call(client: httpx.Client, method: str, url: str, **kwargs) -> httpx.Response:
    try:
        return getattr(client, method)(url, **kwargs)
    except httpx.HTTPError as exc:
        raise _upstream_from_exc(exc) from None


def _load_json_object(response: httpx.Response, action: str) -> dict:
    if response.status_code in (401, 403):
        raise QuarkAuthError("夸克登录态已过期，请重新绑定")
    if response.status_code >= 500:
        raise QuarkUpstreamError("夸克服务暂时不可用，请稍后重试", 502)
    if response.status_code >= 400:
        raise QuarkUpstreamError(f"{action}失败，夸克服务返回异常，请稍后重试", 502)
    try:
        obj = response.json()
    except (json.JSONDecodeError, ValueError, UnicodeDecodeError):
        raise QuarkUpstreamError("夸克服务返回异常，请稍后重试", 502) from None
    if not isinstance(obj, dict):
        raise QuarkUpstreamError("夸克服务返回异常，请稍后重试", 502)
    return obj


def wg_encrypt(plain: str, secure_no: int = WG_SECURE_NO, key: bytes = WG_KEY) -> str:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.padding import PKCS7

    padder = PKCS7(128).padder()
    data = padder.update(plain.encode("utf-8")) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(key)).encryptor()
    cipher = encryptor.update(data) + encryptor.finalize()
    return base64.b64encode(int(secure_no).to_bytes(2, "big") + cipher).decode("ascii")


def wg_decrypt(blob: str, key: bytes = WG_KEY) -> str:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.padding import PKCS7

    raw = base64.b64decode(blob)
    if len(raw) < 18:
        raise ValueError("夸克加密响应无效")
    decryptor = Cipher(algorithms.AES(key), modes.CBC(key)).decryptor()
    padded = decryptor.update(raw[2:]) + decryptor.finalize()
    unpadder = PKCS7(128).unpadder()
    return (unpadder.update(padded) + unpadder.finalize()).decode("utf-8")


def parse_quark_share(value: str) -> tuple[str, str, str]:
    raw = (value or "").strip()
    m = _SHARE_RE.search(raw)
    if not m:
        raise ValueError("需要有效的夸克分享链接")
    pwd_id = m.group(1)
    passcode = ""
    parsed = urlsplit(raw if "://" in raw else "https://" + raw)
    qs = parse_qs(parsed.query)
    for key in ("pwd", "passcode", "pwd_id_pass"):
        if qs.get(key) and qs[key][0]:
            passcode = qs[key][0].strip()
            break
    if not passcode:
        extra = re.search(r"(?:提取码|密码|pwd)[:：\s]*([A-Za-z0-9]{4,8})", raw)
        if extra:
            passcode = extra.group(1)
    canonical = f"https://pan.quark.cn/s/{pwd_id}"
    if passcode:
        canonical += f"?pwd={quote(passcode)}"
    return pwd_id, passcode, canonical


def share_info_hash(pwd_id: str) -> str:
    return hashlib.sha1(f"quark-share:{pwd_id}".encode()).hexdigest()


def looks_like_share(value: str) -> bool:
    return bool(_SHARE_RE.search(value or ""))


def normalize_quark_cookie(cookie: str) -> str:
    raw = (cookie or "").strip()
    if raw.lower().startswith("cookie:"):
        raw = raw.split(":", 1)[1].strip()
    parts = []
    seen = set()
    for item in raw.split(";"):
        item = item.strip()
        if not item or "=" not in item:
            continue
        name, val = item.split("=", 1)
        name = name.strip()
        if not name or name.lower() in seen:
            continue
        seen.add(name.lower())
        parts.append(f"{name}={val.strip()}")
    cookie_str = "; ".join(parts)
    keys = {p.split("=", 1)[0].strip().lower() for p in parts}
    if not cookie_str or not (keys & {"__pus", "__puus", "__uid", "__kps", "ctoken"}):
        raise ValueError("请粘贴有效的夸克网盘 Cookie")
    return cookie_str


def _cookie_fingerprint(cookie: str) -> str:
    return hashlib.sha256(cookie.encode("utf-8", "ignore")).hexdigest()[:16]


def _merge_cookie(cookie: str, set_cookie_headers: list[str]) -> str:
    jar: dict[str, str] = {}
    order: list[str] = []
    for item in (cookie or "").split(";"):
        item = item.strip()
        if not item or "=" not in item:
            continue
        name, val = item.split("=", 1)
        key = name.strip()
        if key not in jar:
            order.append(key)
        jar[key] = val.strip()
    for header in set_cookie_headers:
        first = (header or "").split(";", 1)[0].strip()
        if "=" not in first:
            continue
        name, val = first.split("=", 1)
        key = name.strip()
        if not key:
            continue
        if key not in jar:
            order.append(key)
        jar[key] = val.strip()
    return "; ".join(f"{k}={jar[k]}" for k in order if jar.get(k) != "")


def _http_client(cookie: str = "", host_hint: str = "drive.quark.cn") -> httpx.Client:
    drive_api = (host_hint or "").endswith("drive.quark.cn")
    headers = {
        "User-Agent": PC_CLIENT_UA if drive_api else BROWSER_UA,
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "Origin": DRIVE_ORIGIN,
        "Referer": "https://pan.quark.cn/",
    }
    if cookie:
        headers["Cookie"] = cookie
    proxy_url = ""
    if _classify_resolved_ip(host_hint) == "fake_ip":
        proxy_url = _discover_system_http_proxy(allow_port_probe=True)
    return httpx.Client(
        verify=_TLS_CTX,
        timeout=httpx.Timeout(30.0 if drive_api else 15.0, connect=6.0),
        follow_redirects=True,
        trust_env=False,
        proxy=proxy_url or None,
        headers=headers,
    )


def _header_has_wg(response: httpx.Response) -> bool:
    for key in ("x-u-content-encoding", "content-encoding"):
        raw = (response.headers.get(key) or "").lower()
        parts = [part.strip() for part in raw.split(",") if part.strip()]
        if "wg" in parts or raw == "wg":
            return True
    return False


def _safe_quark_text(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    return _COOKIE_LEAK_RE.sub("[已隐藏]", text)


def _offline_stage(path: str) -> str:
    if "parse" in (path or ""):
        return "parse"
    if "submit" in (path or ""):
        return "submit"
    return "offline"


def _log_offline(stage: str, http_status: int | None, summary: str) -> None:
    safe = _safe_quark_text(summary)[:300]
    _LOG.warning("quark offline %s http=%s %s", stage or "offline", http_status if http_status is not None else "-", safe)


def _parse_finished(data: dict) -> bool:
    if "finished" not in data:
        return bool(data.get("token") and data.get("files"))
    value = data.get("finished")
    if value in (True, 1, "1"):
        return True
    return str(value).strip().lower() == "true"


def _iter_parse_files(files: object) -> list[dict]:
    if isinstance(files, list):
        return [item for item in files if isinstance(item, dict)]
    return []


def _selected_file_nos(files: object) -> list[int]:
    selected: list[int] = []
    seen: set[int] = set()
    for item in _iter_parse_files(files):
        raw = item.get("file_no")
        if raw is None or raw == "":
            continue
        for part in str(raw).split(","):
            token = part.strip()
            if not token or not token.lstrip("-").isdigit():
                continue
            number = int(token)
            if number < 0 or number in seen:
                continue
            seen.add(number)
            selected.append(number)
    return selected


def _submit_task_id(obj: dict) -> str:
    data = obj.get("data") if isinstance(obj.get("data"), dict) else {}
    return str(data.get("task_id") or obj.get("task_id") or "").strip()


def _decode_quark_payload(response: httpx.Response) -> dict:
    text = response.text or ""
    stripped = text.lstrip()
    if _header_has_wg(response) or (stripped and not stripped.startswith("{") and not stripped.startswith("[")):
        obj = json.loads(wg_decrypt(text.strip().strip('"')))
    else:
        obj = response.json()
    if not isinstance(obj, dict):
        raise ValueError("夸克服务返回异常")
    return obj


def _quark_code_int(code: object) -> int:
    try:
        return int(code) if code is not None and str(code).lstrip("-").isdigit() else 0
    except (TypeError, ValueError):
        return 0


def map_quark_business_error(code: object, message: object, action: str) -> str:
    msg = _safe_quark_text(message)
    code_i = _quark_code_int(code)
    low = msg.lower()
    hint = _BUSINESS_CODE_HINTS.get(code_i, "")
    if not hint:
        if any(token in msg for token in ("配额", "次数用完", "次数不足")) or "quota" in low:
            hint = "夸克离线配额不足，请检查会员状态或等待额度重置"
        elif any(token in msg for token in ("空间不足", "容量不足", "空间已满")) or "capacity" in low:
            hint = "夸克网盘空间不足，请清理空间后重试"
        elif any(token in msg for token in ("文件过大", "超过大小")) or "too large" in low:
            hint = "夸克离线文件过大，请更换资源后重试"
        elif any(token in msg for token in ("已存在", "重复任务")) or "already exist" in low:
            hint = "夸克离线任务已存在"
        elif any(token in msg for token in ("链接无效", "无法解析", "解析失败")) or "invalid" in low:
            hint = "夸克无法解析该链接，请检查磁力或分享地址"
        elif "会员" in msg or "vip" in low:
            hint = "夸克会员限制导致无法完成该操作"
    if hint and msg and msg not in hint:
        return f"{hint}：{msg}"
    if hint:
        return hint
    if msg:
        return f"{action}失败：{msg}"
    if code not in (None, ""):
        return f"{action}失败（错误码 {code}）"
    return f"{action}失败，请稍后重试"


def _offline_parse_data(obj: dict) -> dict:
    nested = obj.get("data") if isinstance(obj.get("data"), dict) else {}
    merged: dict = {}
    if nested:
        merged.update(nested)
    for key in ("token", "finished", "title", "files", "task_id"):
        if merged.get(key) in (None, "", []) and key in obj:
            merged[key] = obj.get(key)
    return merged


def _drive_params(extra: dict | None = None) -> dict:
    params = {
        "pr": "ucpro",
        "fr": "pc",
        "uc_param_str": "",
        "__t": str(int(time.time() * 1000)),
        "__dt": "1000",
    }
    if extra:
        params.update({k: str(v) for k, v in extra.items() if v is not None})
    return params


def qr_start() -> dict:
    request_id = uuid.uuid4().hex
    with _http_client(host_hint="uop.quark.cn") as http:
        _http_call(http, "get", "https://pan.quark.cn/")
        r = _http_call(
            http,
            "get",
            QR_TOKEN_URL,
            params={"client_id": "532", "v": "1.2", "request_id": request_id},
        )
        obj = _load_json_object(r, "获取夸克登录二维码")
    token = str((((obj.get("data") or {}).get("members") or {}).get("token") or "")).strip()
    if int(obj.get("status") or 0) != 2000000 or not token:
        raise ValueError("无法获取夸克登录二维码，请稍后重试")
    qr_url = (
        f"{QR_SCAN_URL}?token={quote(token)}&client_id=532&ssb=weblogin"
        "&uc_param_str=&uc_biz_str=S:custom|OPT:SAREA@0|OPT:IMMERSIVE@1|OPT:BACK_BTN_STYLE@0"
    )
    _QR_SESSIONS[token] = {"request_id": request_id, "created": time.time(), "qr_url": qr_url}
    if len(_QR_SESSIONS) > 64:
        oldest = sorted(_QR_SESSIONS, key=lambda k: _QR_SESSIONS[k]["created"])[:16]
        for key in oldest:
            _QR_SESSIONS.pop(key, None)
    return {"token": token, "qr_url": qr_url, "expires_in": 180}


def qr_image(token: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", token or ""):
        raise ValueError("无效的二维码标识")
    sess = _QR_SESSIONS.get(token) or {}
    qr_url = sess.get("qr_url") or (
        f"{QR_SCAN_URL}?token={quote(token)}&client_id=532&ssb=weblogin"
        "&uc_param_str=&uc_biz_str=S:custom|OPT:SAREA@0|OPT:IMMERSIVE@1|OPT:BACK_BTN_STYLE@0"
    )
    return _qr_svg(qr_url).encode("utf-8")


def qr_poll(token: str) -> dict:
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", token or ""):
        raise ValueError("无效的二维码标识")
    sess = _QR_SESSIONS.get(token)
    if not sess:
        return {"state": "expired", "message": "二维码已过期，请刷新重试"}
    request_id = sess.get("request_id") or uuid.uuid4().hex
    with _http_client(host_hint="uop.quark.cn") as http:
        try:
            r = _http_call(
                http,
                "get",
                QR_TICKET_URL,
                params={"client_id": "532", "v": "1.2", "token": token, "request_id": request_id},
            )
            obj = _load_json_object(r, "查询夸克扫码状态")
        except QuarkUpstreamError:
            raise
        except (httpx.HTTPError, json.JSONDecodeError, ValueError):
            return {"state": "waiting", "message": "等待手机扫码"}
        status = int(obj.get("status") or 0)
        if status == 50004001:
            return {"state": "waiting", "message": "打开夸克 App 扫一扫"}
        if status in (50004003, 20000, 50000):
            return {"state": "scanned", "message": "已扫码，请在手机上确认登录"}
        if status in (50004002, 50004004):
            _QR_SESSIONS.pop(token, None)
            return {"state": "expired", "message": "二维码已过期，请点击刷新"}
        ticket = str((((obj.get("data") or {}).get("members") or {}).get("service_ticket") or "")).strip()
        if status != 2000000 or not ticket:
            return {"state": "waiting", "message": "等待确认"}
        cookie, account, uid = _exchange_ticket(ticket)
    _QR_SESSIONS.pop(token, None)
    if not cookie:
        return {"state": "expired", "message": "夸克登录确认未通过，请刷新二维码重试"}
    return {"state": "confirmed", "cookie": cookie, "account": account, "user_id": uid}


def _exchange_ticket(ticket: str) -> tuple[str, str, str]:
    cookie = ""
    account = "我的夸克"
    uid = ""
    with _http_client(host_hint="pan.quark.cn") as http:
        http.follow_redirects = False
        url = ACCOUNT_INFO_URL
        params = {"st": ticket, "lw": "scan"}
        for _ in range(6):
            r = _http_call(http, "get", url, params=params)
            cookie = _merge_cookie(cookie, r.headers.get_list("set-cookie"))
            if r.cookies:
                cookie = _merge_cookie(cookie, [f"{k}={v}" for k, v in r.cookies.items()])
            if r.is_redirect:
                loc = r.headers.get("location") or ""
                if not loc:
                    break
                url = str(r.url.join(loc))
                params = None
                continue
            if r.status_code < 200 or r.status_code >= 300:
                raise QuarkUpstreamError("夸克服务暂时不可用，请稍后重试", 502)
            try:
                obj = r.json()
            except (json.JSONDecodeError, ValueError, UnicodeDecodeError):
                raise QuarkUpstreamError("夸克服务返回异常，请稍后重试", 502) from None
            if not isinstance(obj, dict):
                raise QuarkUpstreamError("夸克服务返回异常，请稍后重试", 502)
            data = obj.get("data") or {}
            account = str(data.get("nickname") or data.get("uid") or account)
            uid = str(data.get("uid") or data.get("user_id") or "")
            break
        if cookie:
            http.headers["Cookie"] = cookie
            http.follow_redirects = True
            cfg = _http_call(http, "get", f"{DRIVE_BASE}/config", params=_drive_params())
            if cfg.status_code >= 500:
                raise QuarkUpstreamError("夸克服务暂时不可用，请稍后重试", 502)
            cookie = _merge_cookie(cookie, cfg.headers.get_list("set-cookie"))
            if cfg.cookies:
                cookie = _merge_cookie(cookie, [f"{k}={v}" for k, v in cfg.cookies.items()])
    try:
        cookie = normalize_quark_cookie(cookie)
    except ValueError:
        return "", account, uid
    return cookie, account, uid


def _qr_svg(text: str) -> str:
    try:
        import segno
    except ImportError as exc:
        raise ValueError("二维码组件不可用") from exc
    qr = segno.make(text, error="m")
    buf = io.BytesIO()
    qr.save(buf, kind="svg", scale=6, border=2)
    svg = buf.getvalue().decode("utf-8")
    if 'xmlns="http://www.w3.org/2000/svg"' not in svg:
        svg = svg.replace("<svg ", '<svg xmlns="http://www.w3.org/2000/svg" ', 1)
    return svg


class QuarkDrive:
    """Native Quark adapter implementing prepare / submit / status / media_files / ls / user_info."""

    def __init__(self, config: dict, http: httpx.Client | None = None):
        self.config = dict(config or {})
        self.cookie = normalize_quark_cookie(str(self.config.get("cookie") or ""))
        self.http = http or _http_client(self.cookie)
        self._own_http = http is None
        if http is not None:
            self.http.headers["Cookie"] = self.cookie
        self._fid_cache: dict[str, str] = {"/": "0"}
        self._fp = _cookie_fingerprint(self.cookie)

    def close(self):
        if self._own_http:
            self.http.close()

    def _remember_cookies(self, response: httpx.Response):
        headers = []
        try:
            headers = response.headers.get_list("set-cookie")
        except Exception:
            raw = response.headers.get("set-cookie")
            if raw:
                headers = [raw]
        if response.cookies:
            headers.extend(f"{k}={v}" for k, v in response.cookies.items())
        if not headers:
            return
        merged = _merge_cookie(self.cookie, headers)
        if merged and merged != self.cookie:
            self.cookie = merged
            self.http.headers["Cookie"] = merged
            self.config["cookie"] = merged

    def _request(self, method: str, url: str, **kwargs) -> httpx.Response:
        return _http_call(self.http, method, url, **kwargs)

    def _parse_json(self, response: httpx.Response, action: str) -> dict:
        self._remember_cookies(response)
        if response.status_code in (401, 403):
            raise QuarkAuthError("夸克登录态已过期，请重新绑定")
        if response.status_code >= 500:
            raise QuarkUpstreamError(
                f"夸克服务暂时不可用，请稍后重试（HTTP {response.status_code}）",
                502,
                http_status=response.status_code,
            )
        client_error = 400 <= response.status_code < 500
        try:
            obj = _decode_quark_payload(response)
        except Exception:
            if client_error:
                raise QuarkUpstreamError(
                    f"{action}失败，夸克服务返回异常，请稍后重试（HTTP {response.status_code}）",
                    502,
                    http_status=response.status_code,
                ) from None
            raise QuarkUpstreamError(
                f"夸克服务返回异常，请稍后重试（HTTP {response.status_code}）",
                502,
                http_status=response.status_code,
            ) from None
        code = obj.get("code")
        code_i = _quark_code_int(code)
        msg = _safe_quark_text(obj.get("message") or obj.get("msg") or "")
        if code_i in _AUTH_CODES or "require login" in msg.lower() or "登录" in msg:
            raise QuarkAuthError("夸克登录态已过期，请重新绑定")
        if client_error:
            if code not in (None, "") or msg:
                raise ValueError(map_quark_business_error(code, msg, action))
            raise QuarkUpstreamError(
                f"{action}失败，夸克服务返回异常，请稍后重试（HTTP {response.status_code}）",
                502,
                http_status=response.status_code,
            )
        return obj

    def _ok(self, obj: dict, action: str):
        code = obj.get("code")
        status = obj.get("status")
        msg = obj.get("message") or obj.get("msg") or ""
        if code not in (0, "0", None, ""):
            if str(code).lstrip("-").isdigit():
                if int(code) != 0:
                    raise ValueError(map_quark_business_error(code, msg, action))
            else:
                raise ValueError(map_quark_business_error(code, msg or code, action))
        if status not in (None, "", 200, "200", 0, "0"):
            status_text = str(status).lstrip("-")
            if status_text.isdigit() and int(status) not in (0, 200) and _quark_code_int(code) != 0:
                raise ValueError(map_quark_business_error(code, msg or status, action))

    def user_info(self) -> dict:
        r = self._request(
            "get",
            "https://pan.quark.cn/1/clouddrive/member",
            params=_drive_params(),
        )
        obj = self._parse_json(r, "读取夸克账号状态")
        data = obj.get("data") or {}
        if not data:
            r2 = self._request("get", ACCOUNT_INFO_URL, params={"fr": "pc", "platform": "pc"})
            obj = self._parse_json(r2, "读取夸克账号状态")
            data = obj.get("data") or {}
        account = str(
            data.get("nickname") or data.get("uid") or self.config.get("account") or "我的夸克"
        )
        uid = str(data.get("uid") or data.get("user_id") or self.config.get("uid") or "")
        total = data.get("total_capacity")
        used = data.get("use_capacity")
        remain = ""
        try:
            if total is not None and used is not None:
                remain_b = max(0, int(total) - int(used))
                remain = _format_size(remain_b)
        except (TypeError, ValueError):
            remain = ""
        return {"ok": True, "account": account, "uid": uid, "space_remain": remain}

    def _list_by_fid(self, fid: str, page_size: int = 100, max_pages: int = 20) -> list[dict]:
        rows: list[dict] = []
        page = 1
        while page <= max_pages:
            r = self._request(
                "get",
                f"{DRIVE_BASE}/file/sort",
                params=_drive_params(
                    {
                        "pdir_fid": fid,
                        "_page": page,
                        "_size": page_size,
                        "_fetch_total": 1,
                        "_sort": "file_type:asc,file_name:asc",
                    }
                ),
            )
            obj = self._parse_json(r, "读取夸克目录")
            self._ok(obj, "读取夸克目录")
            data = obj.get("data") or {}
            batch = data.get("list") or []
            rows.extend(batch)
            total = int(data.get("_total") or data.get("total") or 0)
            if not batch:
                break
            if total and len(rows) >= total:
                break
            if len(batch) < page_size:
                break
            page += 1
        return rows

    def _is_dir(self, entry: dict) -> bool:
        if entry.get("dir") is True:
            return True
        if entry.get("file") is False:
            return True
        try:
            return int(entry.get("file_type") or 1) == 0
        except (TypeError, ValueError):
            return False

    def _resolve_fid(self, path: str, create: bool = False) -> str:
        norm = normalize_cloud_path(path or "/", default="/")
        if norm in self._fid_cache:
            return self._fid_cache[norm]
        parts = [p for p in norm.split("/") if p]
        fid = "0"
        cur = ""
        for part in parts:
            cur = cur + "/" + part
            if cur in self._fid_cache:
                fid = self._fid_cache[cur]
                continue
            found = None
            for entry in self._list_by_fid(fid):
                if self._is_dir(entry) and str(entry.get("file_name") or "") == part:
                    found = str(entry.get("fid") or "")
                    break
            if not found:
                if not create:
                    raise ValueError(f"夸克中找不到目录 {cur}")
                r = self._request(
                    "post",
                    f"{DRIVE_BASE}/file",
                    params=_drive_params(),
                    json={
                        "pdir_fid": fid,
                        "file_name": part,
                        "dir_path": cur,
                        "dir_init_lock": False,
                    },
                )
                obj = self._parse_json(r, "创建夸克目录")
                data = obj.get("data") or {}
                found = str(data.get("fid") or "")
                if not found:
                    for entry in self._list_by_fid(fid):
                        if self._is_dir(entry) and str(entry.get("file_name") or "") == part:
                            found = str(entry.get("fid") or "")
                            break
                if not found:
                    raise ValueError(f"无法在夸克创建目录 {cur}")
            fid = found
            self._fid_cache[cur] = fid
        return fid

    def ls(self, path: str = "/", only_dirs: bool = False) -> list[dict]:
        norm = normalize_cloud_path(path or "/", default="/")
        fid = self._resolve_fid(norm, create=False)
        out = []
        for entry in self._list_by_fid(fid):
            name = str(entry.get("file_name") or "")
            if not name:
                continue
            is_dir = self._is_dir(entry)
            if only_dirs and not is_dir:
                continue
            full = (norm.rstrip("/") + "/" + name) if norm != "/" else ("/" + name)
            item = {
                "name": name,
                "path": full,
                "is_dir": is_dir,
                "size": int(entry.get("size") or 0),
            }
            if is_dir:
                item["fid"] = str(entry.get("fid") or "")
                self._fid_cache[full] = item["fid"]
            out.append(item)
        return out

    def ls_dirs(self, path: str = "/") -> list[dict]:
        return self.ls(path, only_dirs=True)

    def prepare(self, folder: str) -> str:
        return self._resolve_fid(normalize_cloud_path(folder, default="/"), create=True)

    def submit(self, magnet: str, folder: str) -> None:
        raw = (magnet or "").strip()
        if looks_like_share(raw):
            self._submit_share(raw, folder)
            return
        canonical, info_hash = normalize_magnet(raw)
        fid = self._resolve_fid(normalize_cloud_path(folder, default="/"), create=True)
        parsed = self._offline_parse(canonical, fid)
        selected = _selected_file_nos(parsed.get("files"))
        if not selected:
            raise ValueError("夸克解析结果没有可提交的文件，请更换资源后重试")
        payload = {
            "token": parsed.get("token"),
            "entry": "download",
            "parse_mode": 0,
            "pdir_fid": fid,
            "auto_select": False,
            "selected_files": selected,
            "title": parsed.get("title") or "",
        }
        try:
            obj = self._wg_post("/offline/download/submit?api_ver=2", payload, "提交夸克离线任务")
        except QuarkUpstreamError as exc:
            raise mark_quark_submit_uncertain(exc) from None
        task_id = _submit_task_id(obj)
        if not task_id:
            code = _quark_code_int(obj.get("code"))
            if code == 32007 and self.media_files(folder):
                return
            raise ValueError(f"夸克离线添加失败：{obj.get('message') or '请检查离线配额或会员状态'}")
        _TASK_IDS[(self._fp, info_hash)] = task_id
        _TASK_IDS[(self._fp, folder)] = task_id

    def _offline_parse(self, url: str, fid: str = "") -> dict:
        payload = {
            "url": url,
            "fid": "",
            "save_path": "",
            "title": "",
            "parse_mode": 0,
            "cookie": "",
            "referer": "",
            "page_url": "",
            "entry": "download",
            "req_info": {"method": "", "body": "", "is_multipart": False},
            "conflict_mode": 4,
            "auto_download": False,
            "support_v2_play": True,
        }
        last: dict = {}
        for attempt in range(OFFLINE_PARSE_ATTEMPTS):
            obj = self._wg_post("/offline/download/parse?api_ver=2", payload, "解析夸克离线资源")
            data = _offline_parse_data(obj)
            last = data
            if data.get("token") and _parse_finished(data) and _iter_parse_files(data.get("files")):
                return data
            if attempt + 1 < OFFLINE_PARSE_ATTEMPTS:
                time.sleep(OFFLINE_PARSE_INTERVAL)
        if last.get("token") and not _parse_finished(last):
            raise ValueError("夸克磁力解析尚未完成，请稍后重试或改用分享链接")
        raise ValueError("夸克未能解析该磁力，请稍后重试或改用分享链接")

    def _submit_share(self, share_url: str, folder: str) -> None:
        pwd_id, passcode, canonical = parse_quark_share(share_url)
        fid = self._resolve_fid(normalize_cloud_path(folder, default="/"), create=True)
        r = self._request(
            "post",
            f"{SHARE_BASE}/share/sharepage/token",
            params=_drive_params(),
            json={"pwd_id": pwd_id, "passcode": passcode, "support_visit_limit_private_share": True},
        )
        obj = self._parse_json(r, "读取夸克分享")
        self._ok(obj, "读取夸克分享")
        stoken = str((obj.get("data") or {}).get("stoken") or "")
        if not stoken:
            raise ValueError("夸克分享无效或需要提取码")
        files = self._share_files(pwd_id, stoken)
        if not files:
            raise ValueError("夸克分享为空或已失效")
        body = {
            "fid_list": [str(f.get("fid") or "") for f in files],
            "fid_token_list": [str(f.get("share_fid_token") or "") for f in files],
            "to_pdir_fid": fid,
            "pwd_id": pwd_id,
            "stoken": stoken,
            "pdir_fid": "0",
            "pdir_save_all": False,
            "exclude_fids": [],
            "scene": "link",
        }
        try:
            sr = self._request(
                "post",
                f"{SHARE_BASE}/share/sharepage/save",
                params=_drive_params(),
                json=body,
            )
            sobj = self._parse_json(sr, "转存夸克分享")
            self._ok(sobj, "转存夸克分享")
        except QuarkUpstreamError as exc:
            raise mark_quark_submit_uncertain(exc) from None
        task_id = str((sobj.get("data") or {}).get("task_id") or "")
        info_hash = share_info_hash(pwd_id)
        if task_id:
            _TASK_IDS[(self._fp, info_hash)] = task_id
            _TASK_IDS[(self._fp, f"share:{pwd_id}")] = task_id
            _TASK_IDS[(self._fp, folder)] = task_id
        elif not self.media_files(folder):
            raise ValueError("夸克转存未返回任务编号")
        self.config["_last_share"] = canonical

    def _share_files(self, pwd_id: str, stoken: str) -> list[dict]:
        files: list[dict] = []
        page = 1
        while page <= 10:
            r = self._request(
                "get",
                f"{SHARE_BASE}/share/sharepage/detail",
                params=_drive_params(
                    {
                        "pwd_id": pwd_id,
                        "stoken": stoken,
                        "pdir_fid": "0",
                        "force": 0,
                        "_page": page,
                        "_size": 50,
                        "_fetch_total": 1,
                        "_sort": "file_type:asc,file_name:asc",
                        "ver": 2,
                    }
                ),
            )
            obj = self._parse_json(r, "读取夸克分享文件")
            self._ok(obj, "读取夸克分享文件")
            batch = ((obj.get("data") or {}).get("list") or [])
            files.extend(batch)
            if len(batch) < 50:
                break
            page += 1
        return files

    def _wg_post(self, path: str, payload: dict, action: str) -> dict:
        url = DRIVE_BASE + path
        if "?" in path:
            url = DRIVE_BASE + path.split("?", 1)[0]
            extra = dict(x.split("=", 1) for x in path.split("?", 1)[1].split("&") if "=" in x)
        else:
            extra = {}
        params = _drive_params(extra)
        body = wg_encrypt(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))
        stage = _offline_stage(path)
        try:
            r = self._request(
                "post",
                url,
                params=params,
                content=body.encode("ascii"),
                headers={
                    "Content-Type": "application/json",
                    "X-U-Content-Encoding": "wg",
                },
            )
        except QuarkUpstreamError as exc:
            if not exc.stage:
                exc.stage = stage
            _log_offline(stage, exc.http_status, str(exc))
            raise
        try:
            obj = self._parse_json(r, action)
            self._ok(obj, action)
        except QuarkAuthError as exc:
            _log_offline(stage, r.status_code, str(exc))
            raise
        except QuarkUpstreamError as exc:
            if exc.http_status is None:
                exc.http_status = r.status_code
            if not exc.stage:
                exc.stage = stage
            _log_offline(stage, r.status_code, str(exc))
            raise
        except ValueError as exc:
            _log_offline(stage, r.status_code, str(exc))
            raise
        _log_offline(stage, r.status_code, "ok")
        return obj

    def _task_status(self, task_id: str) -> dict | None:
        r = self._request("get", f"{DRIVE_BASE}/task", params=_drive_params({"task_id": task_id, "retry_index": 0}))
        if r.status_code == 404:
            return None
        obj = self._parse_json(r, "查询夸克任务进度")
        if int(obj.get("code") or 0) == 14013:
            return None
        data = obj.get("data") or {}
        if not data:
            return None
        st = int(data.get("status") or 0)
        progress_raw = float(data.get("progress") or 0)
        progress = progress_raw / 10.0 if progress_raw > 100 else progress_raw
        progress = max(0.0, min(100.0, progress))
        if st == 2 or progress >= 100:
            return {"status": "finished", "progress": 100.0, "task_id": task_id}
        if st in (3, 4):
            return {"status": "error", "progress": progress, "task_id": task_id}
        if st == 1:
            return {"status": "downloading", "progress": progress, "task_id": task_id}
        return {"status": "pending", "progress": progress, "task_id": task_id}

    def status(self, info_hash: str, folder: str = "") -> dict:
        keys = [
            (self._fp, (info_hash or "").lower()),
            (self._fp, info_hash or ""),
            (self._fp, folder or ""),
        ]
        task_id = ""
        for key in keys:
            task_id = _TASK_IDS.get(key) or ""
            if task_id:
                break
        if not task_id and (info_hash or "").startswith("share:"):
            task_id = _TASK_IDS.get((self._fp, info_hash)) or ""
        if task_id:
            found = self._task_status(task_id)
            if found:
                return found
        listed = self._match_listed_task(info_hash, folder)
        if listed:
            return listed
        if folder and self.media_files(folder):
            return {"status": "finished", "progress": 100.0}
        return {"status": "unknown", "progress": 0.0}

    def _match_listed_task(self, info_hash: str, folder: str) -> dict | None:
        try:
            r = self._request(
                "get",
                f"{DRIVE_BASE}/task/current/list",
                params=_drive_params({"task_type": 5, "status": "0,1,2,3,4"}),
            )
            obj = self._parse_json(r, "查询夸克离线队列")
        except QuarkAuthError:
            raise
        except Exception:
            return None
        rows = ((obj.get("data") or {}).get("list") or obj.get("data") or [])
        if isinstance(rows, dict):
            rows = rows.get("list") or []
        target = (info_hash or "").lower()
        folder_name = posixpath.basename(folder.rstrip("/")) if folder else ""
        for item in rows:
            blob = json.dumps(item, ensure_ascii=False).lower()
            title = str(item.get("task_title") or item.get("title") or "")
            if target and target in blob:
                tid = str(item.get("task_id") or "")
                if tid:
                    return self._task_status(tid)
            if folder_name and folder_name.lower() in title.lower():
                tid = str(item.get("task_id") or "")
                if tid:
                    return self._task_status(tid)
        return None

    def media_files(self, folder: str) -> list[str]:
        found: list[str] = []

        def walk(path: str, depth: int):
            if depth > 5:
                return
            try:
                items = self.ls(path)
            except QuarkAuthError:
                raise
            except Exception:
                return
            for it in items:
                if it["is_dir"]:
                    walk(it["path"], depth + 1)
                else:
                    ext = posixpath.splitext(it["name"])[1].lower()
                    if ext in MEDIA_EXTS and int(it.get("size") or 0) > 0:
                        found.append(it["path"])

        walk(normalize_cloud_path(folder, default="/"), 0)
        return found


def _format_size(num: int) -> str:
    value = float(num)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if value < 1024 or unit == "PB":
            if unit == "B":
                return f"{int(value)} {unit}"
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{num} B"
