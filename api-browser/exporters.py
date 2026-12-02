# -*- coding: utf-8 -*-
"""تحويل سجل الجلسة (records) إلى: HAR و Postman Collection v2.1 و OpenAPI 3 وملفات الكوكيز.

السجل (ملف .jsonl) هو المصدر الأساسي، وكل الملفات الثانية تُولَّد منه من جديد
(عند التسجيل، وعند الحفظ من لوحة التحكم).
"""

import json
import os
import re
import shutil
import uuid
from collections import OrderedDict
from urllib.parse import urlparse, parse_qsl

import cookies as ck

SKIP_HEADERS = {
    "host", "content-length", "connection", "accept-encoding", "sec-ch-ua",
    "sec-ch-ua-mobile", "sec-ch-ua-platform", "sec-fetch-dest", "sec-fetch-mode",
    "sec-fetch-site", "sec-fetch-user", "user-agent", "referer", "origin", "accept-language",
    "priority", "dnt", "pragma", "cache-control", "upgrade-insecure-requests",
}
MAX_EXAMPLES = 3

_ID_PATTERNS = [
    re.compile(r"^\d+$"),
    re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"),
    re.compile(r"^[0-9a-fA-F]{16,}$"),
    re.compile(r"^(?=.*\d)[A-Za-z0-9_-]{20,}$"),
]


def _is_id(seg):
    return any(p.match(seg) for p in _ID_PATTERNS)


def template_path(path):
    """/users/123/posts/abc-uuid -> /users/{id}/posts/{id2}"""
    out, n = [], 0
    for seg in path.split("/"):
        if seg and _is_id(seg):
            n += 1
            out.append("{id}" if n == 1 else "{id%d}" % n)
        else:
            out.append(seg)
    return "/".join(out) or "/"


def _try_json(text):
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        return None


def _clean(headers):
    return OrderedDict((k, v) for k, v in (headers or {}).items() if not k.startswith(":"))


def _var(name):
    return re.sub(r"[^A-Za-z0-9]", "_", name)


# ---------------------------------------------------------------- HAR
def record_to_har(rec):
    req_h = _clean(rec.get("request_headers"))
    resp_h = _clean(rec.get("response_headers"))
    ctype = (ck.header(resp_h, "content-type") or "").lower()
    body = rec.get("response_body") or ""
    content = {"size": rec.get("size", len(body)), "mimeType": ctype, "text": body}
    if rec.get("response_encoding"):
        content["encoding"] = rec["response_encoding"]

    resp_headers = [{"name": k, "value": v} for k, v in resp_h.items() if k.lower() != "set-cookie"]
    lines = ck.set_cookie_lines(rec)
    resp_headers += [{"name": "set-cookie", "value": l} for l in lines]
    resp_cookies = []
    for l in lines:
        c = ck.parse_set_cookie(l)
        if c:
            resp_cookies.append({k: c[k] for k in ("name", "value", "path", "httpOnly", "secure") if k in c})

    u = urlparse(rec.get("url", ""))
    entry = {
        "startedDateTime": rec.get("time"),
        "time": rec.get("duration", 0) or 0,
        "request": {
            "method": rec.get("method"),
            "url": rec.get("url"),
            "httpVersion": "HTTP/1.1",
            "headers": [{"name": k, "value": v} for k, v in req_h.items()],
            "queryString": [{"name": k, "value": v} for k, v in parse_qsl(u.query, keep_blank_values=True)],
            "cookies": [{"name": k, "value": v}
                        for k, v in ck.parse_cookie_header(ck.header(req_h, "cookie"))],
            "headersSize": -1,
            "bodySize": len(rec.get("request_body") or ""),
        },
        "response": {
            "status": rec.get("status", 0),
            "statusText": rec.get("status_text", ""),
            "httpVersion": "HTTP/1.1",
            "headers": resp_headers,
            "cookies": resp_cookies,
            "content": content,
            "redirectURL": ck.header(resp_h, "location") or "",
            "headersSize": -1,
            "bodySize": rec.get("size", len(body)),
        },
        "cache": {},
        "timings": {"send": 0, "wait": rec.get("duration", 0) or 0, "receive": 0},
        "_resourceType": rec.get("type"),
    }
    if rec.get("request_body") is not None:
        entry["request"]["postData"] = {
            "mimeType": ck.header(req_h, "content-type") or "",
            "text": rec["request_body"],
        }
    return entry


def to_har(records):
    return {"log": {
        "version": "1.2",
        "creator": {"name": "API Browser", "version": "2.0"},
        "pages": [],
        "entries": [record_to_har(r) for r in records],
    }}


def har_to_records(har):
    recs = []
    for e in har.get("log", {}).get("entries", []):
        req, resp = e.get("request", {}), e.get("response", {})
        content = resp.get("content", {})
        resp_h = OrderedDict()
        set_cookies = []
        for h in resp.get("headers", []):
            if h["name"].lower() == "set-cookie":
                set_cookies.append(h["value"])
            else:
                resp_h[h["name"]] = h["value"]
        recs.append({
            "time": e.get("startedDateTime"),
            "method": req.get("method", "GET"),
            "url": req.get("url", ""),
            "type": e.get("_resourceType", "xhr"),
            "status": resp.get("status", 0),
            "status_text": resp.get("statusText", ""),
            "request_headers": OrderedDict((h["name"], h["value"]) for h in req.get("headers", [])),
            "request_body": (req.get("postData") or {}).get("text"),
            "response_headers": resp_h,
            "set_cookies": set_cookies,
            "response_body": content.get("text", ""),
            "response_encoding": content.get("encoding"),
            "size": content.get("size", 0),
            "duration": e.get("time", 0),
        })
    return recs


# ---------------------------------------------------------------- Postman
def to_postman(records, analysis, name="API Browser Capture"):
    folders = OrderedDict()
    items_index = {}
    variables = OrderedDict()
    sites = (analysis or {}).get("sites", {})

    for rec in records:
        u = urlparse(rec.get("url", ""))
        host = u.netloc
        site = ck.site_of(u.hostname)
        key = (rec.get("method"), host, template_path(u.path))

        headers = []
        for k, v in _clean(rec.get("request_headers")).items():
            kl = k.lower()
            if kl in SKIP_HEADERS:
                continue
            if kl == "cookie":
                var = "cookie_" + _var(site)
                variables[var] = sites.get(site, {}).get("cookie_header") or v
                v = "{{%s}}" % var
            elif kl == "authorization":
                var = "auth_" + _var(host)
                variables[var] = v
                v = "{{%s}}" % var
            headers.append({"key": k, "value": v})

        pm_req = {
            "method": rec.get("method"),
            "header": headers,
            "url": {
                "raw": rec.get("url"),
                "protocol": u.scheme,
                "host": (u.hostname or "").split("."),
                "path": [s for s in u.path.split("/") if s],
                "query": [{"key": k, "value": v} for k, v in parse_qsl(u.query, keep_blank_values=True)],
            },
        }
        if u.port:
            pm_req["url"]["port"] = str(u.port)
        body = rec.get("request_body")
        if body:
            mime = (ck.header(rec.get("request_headers"), "content-type") or "").lower()
            if "x-www-form-urlencoded" in mime:
                pm_req["body"] = {"mode": "urlencoded", "urlencoded": [
                    {"key": k, "value": v} for k, v in parse_qsl(body, keep_blank_values=True)]}
            else:
                pm_req["body"] = {"mode": "raw", "raw": body,
                                  "options": {"raw": {"language": "json" if "json" in mime else "text"}}}

        resp_h = _clean(rec.get("response_headers"))
        example = {
            "name": ("%s %s" % (rec.get("status", ""), rec.get("status_text") or "")).strip(),
            "originalRequest": pm_req,
            "status": rec.get("status_text") or "",
            "code": rec.get("status", 0),
            "_postman_previewlanguage": "json" if "json" in (ck.header(resp_h, "content-type") or "") else "text",
            "header": [{"key": k, "value": v} for k, v in resp_h.items()],
            "body": rec.get("response_body", "") if not rec.get("response_encoding") else "",
        }

        if key in items_index:
            item = items_index[key]
            if len(item["response"]) < MAX_EXAMPLES:
                item["response"].append(example)
            continue
        item = {"name": "%s %s" % (rec.get("method"), template_path(u.path)),
                "request": pm_req, "response": [example]}
        items_index[key] = item
        folders.setdefault(host, []).append(item)

    return {
        "info": {
            "_postman_id": str(uuid.uuid4()),
            "name": name,
            "description": "متغيرات cookie_* و auth_* تحتوي جلسة الدخول — حدّثها من Variables لما تنتهي.",
            "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
        },
        "variable": [{"key": k, "value": v, "type": "string"} for k, v in variables.items()],
        "item": [{"name": host, "item": items} for host, items in folders.items()],
    }


# ---------------------------------------------------------------- OpenAPI
def infer_schema(v):
    if isinstance(v, dict):
        return {"type": "object", "properties": {k: infer_schema(x) for k, x in v.items()}}
    if isinstance(v, list):
        items = {}
        for x in v[:20]:
            items = merge_schema(items, infer_schema(x))
        return {"type": "array", "items": items}
    if isinstance(v, bool):
        return {"type": "boolean"}
    if isinstance(v, int):
        return {"type": "integer"}
    if isinstance(v, float):
        return {"type": "number"}
    if v is None:
        return {"nullable": True}
    return {"type": "string"}


def merge_schema(a, b):
    if not a:
        return b
    if not b:
        return a
    if a.get("type") == "object" and b.get("type") == "object":
        props = dict(a.get("properties", {}))
        for k, s in b.get("properties", {}).items():
            props[k] = merge_schema(props.get(k), s)
        return {"type": "object", "properties": props}
    if a.get("type") == "array" and b.get("type") == "array":
        return {"type": "array", "items": merge_schema(a.get("items"), b.get("items"))}
    if a.get("nullable") and "type" not in a:
        return dict(b, nullable=True)
    if b.get("nullable") and "type" not in b:
        return dict(a, nullable=True)
    if {a.get("type"), b.get("type")} == {"integer", "number"}:
        return {"type": "number"}
    return a


def _guess_type(val):
    if re.fullmatch(r"-?\d+", val or ""):
        return "integer"
    if re.fullmatch(r"-?\d+\.\d+", val or ""):
        return "number"
    if val in ("true", "false"):
        return "boolean"
    return "string"


def to_openapi(records, analysis):
    docs = {}
    sites = (analysis or {}).get("sites", {})
    for rec in records:
        u = urlparse(rec.get("url", ""))
        host = u.netloc
        site = ck.site_of(u.hostname)
        doc = docs.setdefault(host, {
            "openapi": "3.0.3",
            "info": {"title": "%s API (captured)" % host, "version": "1.0.0"},
            "servers": [{"url": "%s://%s" % (u.scheme, host)}],
            "paths": {},
            "components": {"securitySchemes": {}},
        })
        schemes = doc["components"]["securitySchemes"]
        path_t = template_path(u.path)
        op = doc["paths"].setdefault(path_t, {}).setdefault(rec.get("method", "GET").lower(), {
            "summary": "%s %s" % (rec.get("method"), path_t),
            "parameters": [],
            "responses": {},
        })

        names = {p["name"] for p in op["parameters"]}
        for t_seg, r_seg in zip(path_t.split("/"), u.path.split("/")):
            if t_seg.startswith("{"):
                n = t_seg.strip("{}")
                if n not in names:
                    op["parameters"].append({"name": n, "in": "path", "required": True,
                                             "schema": {"type": _guess_type(r_seg)}, "example": r_seg})
                    names.add(n)
        for k, v in parse_qsl(u.query, keep_blank_values=True):
            if k not in names:
                op["parameters"].append({"name": k, "in": "query", "required": False,
                                         "schema": {"type": _guess_type(v)}, "example": v})
                names.add(k)

        # المصادقة
        hdrs = {k.lower(): v for k, v in _clean(rec.get("request_headers")).items()}
        sec = []
        auth = hdrs.get("authorization", "")
        if auth.lower().startswith("bearer"):
            jwt = ck.decode_jwt(auth)
            schemes["bearerAuth"] = {"type": "http", "scheme": "bearer"}
            if jwt:
                schemes["bearerAuth"]["bearerFormat"] = "JWT"
            sec.append({"bearerAuth": []})
        elif auth.lower().startswith("basic"):
            schemes["basicAuth"] = {"type": "http", "scheme": "basic"}
            sec.append({"basicAuth": []})
        for hk in hdrs:
            if hk in ("x-api-key", "api-key", "apikey", "x-auth-token", "x-access-token"):
                schemes[hk] = {"type": "apiKey", "in": "header", "name": hk}
                sec.append({hk: []})
        sent = {n for n, _ in ck.parse_cookie_header(hdrs.get("cookie"))}
        login_names = [n for n in sites.get(site, {}).get("login_names", []) if n in sent]
        if login_names:
            sname = "cookie_" + _var(login_names[0])
            schemes[sname] = {"type": "apiKey", "in": "cookie", "name": login_names[0],
                              "description": "كوكي جلسة الدخول"}
            sec.append({sname: []})
        if sec:
            op["security"] = sec

        body = rec.get("request_body")
        if body:
            mime = (ck.header(rec.get("request_headers"), "content-type") or "application/octet-stream").split(";")[0].strip()
            data = _try_json(body)
            if data is None and "x-www-form-urlencoded" in mime:
                data = dict(parse_qsl(body, keep_blank_values=True))
            media = op.setdefault("requestBody", {"content": {}})["content"].setdefault(mime, {})
            if data is not None:
                media["schema"] = merge_schema(media.get("schema"), infer_schema(data))
                media.setdefault("example", data)
            else:
                media.setdefault("schema", {"type": "string"})

        code = str(rec.get("status", 0))
        r = op["responses"].setdefault(code, {"description": rec.get("status_text") or code})
        rmime = (ck.header(rec.get("response_headers"), "content-type") or "").split(";")[0].strip()
        if rmime and not rec.get("response_encoding"):
            data = _try_json(rec.get("response_body"))
            media = r.setdefault("content", {}).setdefault(rmime, {})
            if data is not None:
                media["schema"] = merge_schema(media.get("schema"), infer_schema(data))
                media.setdefault("example", data)
            else:
                media.setdefault("schema", {"type": "string"})

    for d in docs.values():
        if not d["components"]["securitySchemes"]:
            del d["components"]
        for ops in d["paths"].values():
            for op in ops.values():
                if not op["parameters"]:
                    del op["parameters"]
    return docs


# ---------------------------------------------------------------- write
def _safe(name):
    return re.sub(r"[^A-Za-z0-9._-]", "_", name)


def _write(path, data, is_json=True):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        if is_json:
            json.dump(data, f, ensure_ascii=False, indent=1)
        else:
            f.write(data)
    os.replace(tmp, path)


def session_files(base):
    return {
        "apilog": base + ".apilog",
        "jsonl": base + ".jsonl",
        "har": base + ".har",
        "postman": base + ".postman_collection.json",
        "openapi": base + "_openapi",
        "cookies": base + ".cookies.json",
        "cookies_txt": base + ".cookies.txt",
        "lock": base + ".lock",
    }


def write_records(base, records):
    lines = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in records)
    _write(session_files(base)["jsonl"], lines, is_json=False)


def read_records(base):
    recs = []
    path = session_files(base)["jsonl"]
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        recs.append(json.loads(line))
                    except ValueError:
                        pass
    return recs


def export_all(records, analysis, base):
    """base بدون امتداد، مثال logs/api_20261116_1522"""
    f = session_files(base)
    _write(f["har"], to_har(records))
    _write(f["postman"], to_postman(records, analysis, os.path.basename(base)))
    if os.path.isdir(f["openapi"]):
        shutil.rmtree(f["openapi"])
    os.makedirs(f["openapi"], exist_ok=True)
    for host, doc in to_openapi(records, analysis).items():
        _write(os.path.join(f["openapi"], _safe(host) + ".openapi.json"), doc)
    if analysis is not None:
        _write(f["cookies"], analysis)
        _write(f["cookies_txt"], ck.to_netscape(analysis), is_json=False)


# ---------------------------------------------------------------- ملف الجلسة الواحد
SESSION_FORMAT = "api-browser-session"


def write_session(path, records, analysis, meta=None):
    """ملف .apilog واحد فيه كل شيء: الطلبات + الكوكيز المحللة. هذا الملف تفتحه لوحة الإعدادات."""
    data = OrderedDict([
        ("format", SESSION_FORMAT),
        ("version", 2),
        ("saved", __import__("datetime").datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        ("meta", meta or {}),
        ("records", records),
        ("cookies", analysis),
    ])
    _write(path, data)


def read_session(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict) or data.get("format") != SESSION_FORMAT:
        raise ValueError("هذا ليس ملف جلسة API Browser")
    return data
