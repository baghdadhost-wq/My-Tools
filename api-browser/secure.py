# -*- coding: utf-8 -*-
"""حماية الجلسات:
- تشفير ملف .apilog بكلمة سر (AES-256-GCM، والمفتاح من كلمة السر بـ PBKDF2-SHA256)
- إخفاء الأسرار (كوكيز، توكنات، كلمات سر) لنسخة تقدر تشاركها بأمان
"""

import base64
import copy
import hashlib
import json
import os
import re
from urllib.parse import urlparse, urlunparse, parse_qsl, urlencode

import cookies as ck

ENC_FORMAT = "api-browser-session-encrypted"
ITERATIONS = 600_000
MASK = "***"


class NeedPassword(Exception):
    """الملف مشفر ويحتاج كلمة سر (أو كلمة السر خطأ)"""

    def __init__(self, msg="الملف محمي بكلمة سر", wrong=False):
        super().__init__(msg)
        self.wrong = wrong


def available():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401
        return True
    except ImportError:
        return False


def _aes():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        raise RuntimeError("التشفير يحتاج مكتبة cryptography — شغّل: python -m pip install cryptography")
    return AESGCM


def _key(password, salt, iterations):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=32)


def is_encrypted(obj):
    return isinstance(obj, dict) and obj.get("format") == ENC_FORMAT


def encrypt(data: bytes, password: str) -> dict:
    if not password:
        raise ValueError("كلمة السر فارغة")
    AESGCM = _aes()
    salt, nonce = os.urandom(16), os.urandom(12)
    ct = AESGCM(_key(password, salt, ITERATIONS)).encrypt(nonce, data, ENC_FORMAT.encode())
    return {
        "format": ENC_FORMAT, "version": 1, "cipher": "AES-256-GCM",
        "kdf": "PBKDF2-SHA256", "iterations": ITERATIONS,
        "salt": base64.b64encode(salt).decode(), "nonce": base64.b64encode(nonce).decode(),
        "data": base64.b64encode(ct).decode(),
    }


def decrypt(obj: dict, password: str) -> bytes:
    if not password:
        raise NeedPassword()
    AESGCM = _aes()
    try:
        key = _key(password, base64.b64decode(obj["salt"]), int(obj.get("iterations", ITERATIONS)))
        return AESGCM(key).decrypt(base64.b64decode(obj["nonce"]), base64.b64decode(obj["data"]),
                                   ENC_FORMAT.encode())
    except NeedPassword:
        raise
    except Exception:
        raise NeedPassword("كلمة السر غير صحيحة", wrong=True)


# ------------------------------------------------------------------ masking
SECRET_NAME = re.compile(
    r"(pass(word|wd)?$|^pwd$|secret|token|otp|^pin$|cvv|card_?num|ssn|api_?key|apikey|auth|"
    r"session|^sid$|sessid|signature|^sig$|private|credential|access_?key|refresh|jwt|bearer|cookie)", re.I)
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")


def _m(v):
    return MASK if v not in (None, "") else v


def _mask_text(t):
    return JWT_RE.sub(MASK + "JWT" + MASK, t) if isinstance(t, str) else t


def _mask_obj(o):
    if isinstance(o, dict):
        return {k: (_m(v) if SECRET_NAME.search(str(k)) and not isinstance(v, (dict, list)) else _mask_obj(v))
                for k, v in o.items()}
    if isinstance(o, list):
        return [_mask_obj(x) for x in o]
    return _mask_text(o)


def mask_body(text, ctype=""):
    if not text or not isinstance(text, str):
        return text
    try:
        return json.dumps(_mask_obj(json.loads(text)), ensure_ascii=False)
    except ValueError:
        pass
    if "x-www-form-urlencoded" in (ctype or "") or re.fullmatch(r"[^=&\s]+=[^&\s]*(&[^=&\s]+=[^&\s]*)*", text[:5000] or "-"):
        pairs = parse_qsl(text, keep_blank_values=True)
        if pairs:
            return urlencode([(k, MASK if SECRET_NAME.search(k) else v) for k, v in pairs])
    return _mask_text(text)


def mask_url(url):
    u = urlparse(url)
    if not u.query:
        return url
    q = [(k, MASK if SECRET_NAME.search(k) else _mask_text(v)) for k, v in parse_qsl(u.query, keep_blank_values=True)]
    return urlunparse(u._replace(query=urlencode(q, safe="*")))


def mask_headers(h):
    out = {}
    for k, v in (h or {}).items():
        kl = k.lower()
        if kl == "cookie":
            out[k] = "; ".join("%s=%s" % (n, MASK) for n, _ in ck.parse_cookie_header(v))
        elif kl == "authorization":
            scheme = v.split(" ", 1)[0] if " " in v else ""
            out[k] = (scheme + " " + MASK).strip()
        elif SECRET_NAME.search(kl) and kl not in ("access-control-allow-credentials",):
            out[k] = MASK
        else:
            out[k] = _mask_text(v)
    return out


def mask_set_cookie(line):
    name, _, rest = line.partition("=")
    attrs = rest.split(";", 1)
    return "%s=%s%s" % (name, MASK, (";" + attrs[1]) if len(attrs) > 1 else "")


def mask_records(records):
    out = []
    for r in records:
        r = copy.deepcopy(r)
        r["url"] = mask_url(r.get("url", ""))
        r["request_headers"] = mask_headers(r.get("request_headers"))
        r["response_headers"] = mask_headers(r.get("response_headers"))
        if r.get("set_cookies"):
            r["set_cookies"] = [mask_set_cookie(l) for l in r["set_cookies"]]
        r["request_body"] = mask_body(r.get("request_body"), ck.header(r["request_headers"], "content-type"))
        if not r.get("response_encoding"):
            r["response_body"] = mask_body(r.get("response_body"), ck.header(r["response_headers"], "content-type"))
        if r.get("page"):
            r["page"] = mask_url(r["page"])
        out.append(r)
    return out


def mask_analysis(analysis):
    a = copy.deepcopy(analysis or {})
    for s in a.get("sites", {}).values():
        for c in s.get("cookies", []):
            c["value"] = _m(c.get("value"))
            c["jwt"] = None
            if c.get("set_by"):
                c["set_by"]["url"] = mask_url(c["set_by"].get("url") or "")
        s["cookie_header"] = "; ".join("%s=%s" % (c["name"], MASK) for c in s.get("cookies", []))
        s["login_cookie_header"] = "; ".join(
            "%s=%s" % (n, MASK) for n in s.get("login_names", []))
    return a


def mask_storage(storage):
    out = {}
    for origin, areas in (storage or {}).items():
        out[origin] = {}
        for area, kv in areas.items():
            if not isinstance(kv, dict):
                out[origin][area] = kv
                continue
            out[origin][area] = {k: (MASK if SECRET_NAME.search(k) or JWT_RE.search(str(v) or "")
                                     else mask_body(v)) for k, v in kv.items()}
    return out


def mask_websockets(wss):
    out = copy.deepcopy(wss or [])
    for w in out:
        w["url"] = mask_url(w.get("url", ""))
        for f in w.get("frames", []):
            if not f.get("binary"):
                f["data"] = mask_body(f.get("data"))
    return out
