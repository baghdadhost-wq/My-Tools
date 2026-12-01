# -*- coding: utf-8 -*-
"""تحويل طلبات الـ API المسجلة (بصيغة HAR) إلى Postman Collection v2.1 و OpenAPI 3.0"""

import json
import os
import re
import uuid
from collections import OrderedDict
from urllib.parse import urlparse, parse_qsl

SKIP_HEADERS = {
    "host", "content-length", "connection", "accept-encoding", "sec-ch-ua",
    "sec-ch-ua-mobile", "sec-ch-ua-platform", "sec-fetch-dest", "sec-fetch-mode",
    "sec-fetch-site", "user-agent", "referer", "origin", "accept-language",
    "priority", "dnt", "pragma", "cache-control",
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
    p = "/".join(out)
    return p or "/"


def _try_json(text):
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        return None


def _header_map(lst):
    return {h["name"]: h["value"] for h in lst if not h["name"].startswith(":")}


# ---------------------------------------------------------------- Postman
def to_postman(entries, name="API Browser Capture"):
    folders = OrderedDict()
    items_index = {}

    for e in entries:
        req, resp = e["request"], e["response"]
        u = urlparse(req["url"])
        host = u.netloc
        key = (req["method"], host, template_path(u.path))

        headers = [{"key": k, "value": v}
                   for k, v in _header_map(req["headers"]).items()
                   if k.lower() not in SKIP_HEADERS]
        pm_req = {
            "method": req["method"],
            "header": headers,
            "url": {
                "raw": req["url"],
                "protocol": u.scheme,
                "host": host.split("."),
                "path": [s for s in u.path.split("/") if s],
                "query": [{"key": k, "value": v} for k, v in parse_qsl(u.query, keep_blank_values=True)],
            },
        }
        post = req.get("postData")
        if post and post.get("text"):
            mime = (post.get("mimeType") or "").lower()
            if "x-www-form-urlencoded" in mime:
                pm_req["body"] = {"mode": "urlencoded", "urlencoded": [
                    {"key": k, "value": v} for k, v in parse_qsl(post["text"], keep_blank_values=True)]}
            else:
                pm_req["body"] = {"mode": "raw", "raw": post["text"],
                                  "options": {"raw": {"language": "json" if "json" in mime else "text"}}}

        example = {
            "name": f"{resp['status']} {resp.get('statusText') or ''}".strip(),
            "originalRequest": pm_req,
            "status": resp.get("statusText") or "",
            "code": resp["status"],
            "_postman_previewlanguage": "json" if "json" in resp["content"].get("mimeType", "") else "text",
            "header": [{"key": k, "value": v} for k, v in _header_map(resp["headers"]).items()],
            "body": resp["content"].get("text", "") if resp["content"].get("encoding") != "base64" else "",
        }

        if key in items_index:
            item = items_index[key]
            if len(item["response"]) < MAX_EXAMPLES:
                item["response"].append(example)
            continue

        item = {
            "name": f"{req['method']} {template_path(u.path)}",
            "request": pm_req,
            "response": [example],
        }
        items_index[key] = item
        folders.setdefault(host, []).append(item)

    return {
        "info": {
            "_postman_id": str(uuid.uuid4()),
            "name": name,
            "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
        },
        "item": [{"name": host, "item": items} for host, items in folders.items()],
    }


# ---------------------------------------------------------------- OpenAPI
def infer_schema(v):
    if isinstance(v, dict):
        return {"type": "object", "properties": {k: infer_schema(x) for k, x in v.items()}}
    if isinstance(v, list):
        items = {}
        for x in v[:20]:
            items = merge_schema(items, infer_schema(x)) if items else infer_schema(x)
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


def to_openapi(entries):
    """يرجع dict: host -> مستند OpenAPI"""
    docs = {}
    for e in entries:
        req, resp = e["request"], e["response"]
        u = urlparse(req["url"])
        host = u.netloc
        doc = docs.setdefault(host, {
            "openapi": "3.0.3",
            "info": {"title": f"{host} API (captured)", "version": "1.0.0"},
            "servers": [{"url": f"{u.scheme}://{host}"}],
            "paths": {},
            "components": {"securitySchemes": {}},
        })

        path_t = template_path(u.path)
        method = req["method"].lower()
        op = doc["paths"].setdefault(path_t, {}).setdefault(method, {
            "summary": f"{req['method']} {path_t}",
            "parameters": [],
            "responses": {},
        })

        # path params
        names = {p["name"] for p in op["parameters"]}
        real = [s for s in u.path.split("/")]
        for t_seg, r_seg in zip(path_t.split("/"), real):
            if t_seg.startswith("{"):
                n = t_seg.strip("{}")
                if n not in names:
                    op["parameters"].append({"name": n, "in": "path", "required": True,
                                             "schema": {"type": _guess_type(r_seg)}, "example": r_seg})
                    names.add(n)
        # query params
        for k, v in parse_qsl(u.query, keep_blank_values=True):
            if k not in names:
                op["parameters"].append({"name": k, "in": "query", "required": False,
                                         "schema": {"type": _guess_type(v)}, "example": v})
                names.add(k)

        # auth
        hdrs = {k.lower(): v for k, v in _header_map(req["headers"]).items()}
        auth = hdrs.get("authorization", "")
        if auth.lower().startswith("bearer"):
            doc["components"]["securitySchemes"]["bearerAuth"] = {"type": "http", "scheme": "bearer"}
            op["security"] = [{"bearerAuth": []}]
        elif auth.lower().startswith("basic"):
            doc["components"]["securitySchemes"]["basicAuth"] = {"type": "http", "scheme": "basic"}
            op["security"] = [{"basicAuth": []}]
        for hk in hdrs:
            if hk in ("x-api-key", "api-key", "apikey", "x-auth-token"):
                doc["components"]["securitySchemes"][hk] = {"type": "apiKey", "in": "header", "name": hk}
                op["security"] = [{hk: []}]

        # request body
        post = req.get("postData")
        if post and post.get("text"):
            mime = (post.get("mimeType") or "application/octet-stream").split(";")[0].strip()
            data = _try_json(post["text"])
            if data is None and "x-www-form-urlencoded" in mime:
                data = dict(parse_qsl(post["text"], keep_blank_values=True))
            rb = op.setdefault("requestBody", {"content": {}})
            media = rb["content"].setdefault(mime, {})
            if data is not None:
                media["schema"] = merge_schema(media.get("schema"), infer_schema(data))
                media.setdefault("example", data)
            else:
                media.setdefault("schema", {"type": "string"})

        # response
        code = str(resp["status"])
        r = op["responses"].setdefault(code, {"description": resp.get("statusText") or code})
        rmime = (resp["content"].get("mimeType") or "").split(";")[0].strip()
        if rmime and resp["content"].get("encoding") != "base64":
            data = _try_json(resp["content"].get("text"))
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


def _safe(name):
    return re.sub(r"[^A-Za-z0-9._-]", "_", name)


def _write_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def export_all(entries, base_path):
    """base_path بدون امتداد، مثال logs/api_20261116_1522"""
    _write_json(base_path + ".postman_collection.json",
                to_postman(entries, os.path.basename(base_path)))
    oa_dir = base_path + "_openapi"
    os.makedirs(oa_dir, exist_ok=True)
    for host, doc in to_openapi(entries).items():
        _write_json(os.path.join(oa_dir, _safe(host) + ".openapi.json"), doc)
