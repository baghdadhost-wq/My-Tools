# -*- coding: utf-8 -*-
"""أدوات اللوحة: إعادة إرسال طلب، مقارنة جلستين، دمج جلسات، تحليل التخزين،
وتصدير Insomnia وكود Python."""

import base64
import datetime as dt
import gzip
import json
import re
import ssl
import time
import uuid
import zlib
from collections import OrderedDict
from urllib import request as urlreq
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse, parse_qsl

import cookies as ck
from exporters import template_path, SKIP_HEADERS, _clean, _var

TEXT_HINTS = ("json", "text", "xml", "javascript", "graphql", "x-www-form-urlencoded", "html")
HOP = {"host", "content-length", "connection", "accept-encoding", "keep-alive", "transfer-encoding",
       "upgrade", "proxy-connection", "te", "trailer"}


# ------------------------------------------------------------------ replay
class _NoRedirect(urlreq.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def replay(req, verify=True, follow=False, timeout=30):
    """يرسل الطلب فعلياً ويرجع الرد بنفس شكل السجل"""
    method = (req.get("method") or "GET").upper()
    url = req.get("url") or ""
    if urlparse(url).scheme not in ("http", "https"):
        raise ValueError("الرابط لازم يبدأ بـ http أو https")
    headers = {k: v for k, v in (req.get("request_headers") or {}).items()
               if not k.startswith(":") and k.lower() not in HOP}
    body = req.get("request_body")
    data = body.encode("utf-8") if isinstance(body, str) and body != "" else None

    handlers = []
    if not follow:
        handlers.append(_NoRedirect())
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    handlers.append(urlreq.HTTPSHandler(context=ctx))
    opener = urlreq.build_opener(*handlers)
    r = urlreq.Request(url, data=data, method=method, headers=headers)

    t0 = time.time()
    try:
        resp = opener.open(r, timeout=timeout)
        status, reason, hdrs, raw = resp.status, resp.reason, resp.headers, resp.read()
    except HTTPError as e:
        status, reason, hdrs = e.code, e.reason, e.headers
        raw = e.read() if e.fp else b""
    except URLError as e:
        raise RuntimeError("تعذر الاتصال: %s" % e.reason)
    except (OSError, ValueError) as e:
        raise RuntimeError("تعذر الإرسال: %s" % e)
    duration = int((time.time() - t0) * 1000)

    enc = (hdrs.get("Content-Encoding") or "").lower()
    try:
        if enc == "gzip":
            raw = gzip.decompress(raw)
        elif enc == "deflate":
            raw = zlib.decompress(raw)
    except Exception:
        pass
    resp_headers, set_cookies = OrderedDict(), []
    for k, v in hdrs.items():
        if k.lower() == "set-cookie":
            set_cookies.append(v)
        else:
            resp_headers[k] = v
    ctype = (hdrs.get("Content-Type") or "").lower()
    if any(h in ctype for h in TEXT_HINTS) or not ctype:
        body_out, encoding = raw.decode("utf-8", errors="replace"), None
    else:
        body_out, encoding = base64.b64encode(raw).decode(), "base64"
    return {
        "time": dt.datetime.now(dt.timezone.utc).isoformat(),
        "method": method, "url": url, "type": "replay",
        "status": status, "status_text": str(reason or ""), "duration": duration,
        "request_headers": headers, "request_body": body if body != "" else None,
        "response_headers": resp_headers, "set_cookies": set_cookies,
        "response_body": body_out, "response_encoding": encoding, "size": len(raw),
    }


# ------------------------------------------------------------------ storage
def analyze_storage(storage):
    """يصنف عناصر localStorage / sessionStorage: توكن / JWT / عادي"""
    out = OrderedDict()
    for origin in sorted(storage or {}):
        areas = storage[origin]
        items = []
        for area in ("local", "session"):
            for k, v in (areas.get(area) or {}).items():
                v = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
                jwt = ck.decode_jwt(v)
                nested = None
                if not jwt:
                    # توكن داخل JSON (مثل {"access_token": "eyJ..."})
                    m = re.search(r"eyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]*", v or "")
                    if m:
                        nested = ck.decode_jwt(m.group(0))
                is_token = bool(jwt or nested or ck.LOGIN_NAME.search(k))
                items.append({"area": area, "key": k, "value": v, "size": len(v or ""),
                              "token": is_token, "jwt": jwt or nested})
        items.sort(key=lambda x: (not x["token"], x["area"], x["key"]))
        out[origin] = {"items": items, "tokens": sum(1 for x in items if x["token"])}
    return out


# ------------------------------------------------------------------ diff
def _ep(r):
    u = urlparse(r.get("url", ""))
    return "%s %s%s" % (r.get("method"), u.netloc, template_path(u.path))


def diff(a, b):
    """a, b: جلسات {records, cookies(raw list), storage}"""
    def endpoints(recs):
        d = OrderedDict()
        for r in recs:
            e = d.setdefault(_ep(r), {"count": 0, "statuses": set(), "example": r.get("url")})
            e["count"] += 1
            e["statuses"].add(r.get("status"))
        return d
    ea, eb = endpoints(a["records"]), endpoints(b["records"])
    changed = []
    for k in ea:
        if k in eb and ea[k]["statuses"] != eb[k]["statuses"]:
            changed.append({"endpoint": k, "a": sorted(ea[k]["statuses"], key=str),
                            "b": sorted(eb[k]["statuses"], key=str)})

    def cmap(raw):
        return OrderedDict(((ck.site_of(c.get("domain")), c.get("name")), c.get("value")) for c in raw)
    ca, cb = cmap(a["cookies"]), cmap(b["cookies"])

    def smap(st):
        d = OrderedDict()
        for origin, areas in (st or {}).items():
            for area, kv in areas.items():
                if isinstance(kv, dict):
                    for k, v in kv.items():
                        d[(origin, area, k)] = v
        return d
    sa, sb = smap(a.get("storage")), smap(b.get("storage"))

    def pack(keys, src, label):
        return [{"site": k[0], "name": k[1], label: src[k]} for k in keys]
    return {
        "endpoints": {
            "only_a": [{"endpoint": k, "count": ea[k]["count"], "example": ea[k]["example"]} for k in ea if k not in eb],
            "only_b": [{"endpoint": k, "count": eb[k]["count"], "example": eb[k]["example"]} for k in eb if k not in ea],
            "changed": changed,
            "same": sum(1 for k in ea if k in eb),
        },
        "cookies": {
            "added": pack([k for k in cb if k not in ca], cb, "value"),
            "removed": pack([k for k in ca if k not in cb], ca, "value"),
            "changed": [{"site": k[0], "name": k[1], "a": ca[k], "b": cb[k]} for k in ca if k in cb and ca[k] != cb[k]],
            "same": sum(1 for k in ca if k in cb and ca[k] == cb[k]),
        },
        "storage": {
            "added": [{"origin": k[0], "area": k[1], "key": k[2], "value": sb[k]} for k in sb if k not in sa],
            "removed": [{"origin": k[0], "area": k[1], "key": k[2], "value": sa[k]} for k in sa if k not in sb],
            "changed": [{"origin": k[0], "area": k[1], "key": k[2], "a": sa[k], "b": sb[k]}
                        for k in sa if k in sb and sa[k] != sb[k]],
        },
        "totals": {"a": len(a["records"]), "b": len(b["records"])},
    }


# ------------------------------------------------------------------ merge
def merge(sessions):
    """دمج عدة جلسات: الطلبات مرتبة بالوقت، الكوكيز والتخزين الأحدث يفوز"""
    records, wss, storage = [], [], OrderedDict()
    cookies = OrderedDict()
    for s in sessions:
        records += s.get("records", [])
        wss += s.get("websockets") or []
        for c in s.get("cookies", []):
            cookies[(c.get("domain"), c.get("path"), c.get("name"))] = c
        for origin, areas in (s.get("storage") or {}).items():
            o = storage.setdefault(origin, {"local": {}, "session": {}})
            for area, kv in areas.items():
                if isinstance(kv, dict):
                    o.setdefault(area, {}).update(kv)
    records.sort(key=lambda r: r.get("time") or "")
    wss.sort(key=lambda w: w.get("opened") or "")
    return records, list(cookies.values()), storage, wss


def dedupe(records, keep=1):
    """يبقي أول N أمثلة لكل واجهة (طريقة + موقع + مسار)"""
    seen, out = {}, []
    for r in records:
        k = _ep(r)
        seen[k] = seen.get(k, 0) + 1
        if seen[k] <= keep:
            out.append(r)
    return out


# ------------------------------------------------------------------ Insomnia
def to_insomnia(records, analysis, name="API Browser Capture"):
    sites = (analysis or {}).get("sites", {})
    wid, eid = "wrk_" + uuid.uuid4().hex[:12], "env_" + uuid.uuid4().hex[:12]
    res = [{"_id": wid, "_type": "workspace", "name": name, "description": "", "scope": "collection"}]
    env, folders, seen = OrderedDict(), OrderedDict(), set()
    reqs = []
    for i, r in enumerate(records):
        u = urlparse(r.get("url", ""))
        key = _ep(r)
        if key in seen:
            continue
        seen.add(key)
        if u.netloc not in folders:
            folders[u.netloc] = "fld_" + uuid.uuid4().hex[:12]
        headers = []
        for k, v in _clean(r.get("request_headers")).items():
            kl = k.lower()
            if kl in SKIP_HEADERS:
                continue
            if kl == "cookie":
                var = "cookie_" + _var(ck.site_of(u.hostname))
                env[var] = sites.get(ck.site_of(u.hostname), {}).get("cookie_header") or v
                v = "{{ _.%s }}" % var
            elif kl == "authorization":
                var = "auth_" + _var(u.netloc)
                env[var] = v
                v = "{{ _.%s }}" % var
            headers.append({"name": k, "value": v})
        item = {"_id": "req_" + uuid.uuid4().hex[:12], "_type": "request", "parentId": folders[u.netloc],
                "name": "%s %s" % (r.get("method"), template_path(u.path)),
                "method": r.get("method"), "url": r.get("url"), "headers": headers,
                "body": {}, "metaSortKey": -i}
        if r.get("request_body"):
            item["body"] = {"mimeType": (ck.header(r.get("request_headers"), "content-type") or "text/plain").split(";")[0],
                            "text": r["request_body"]}
        reqs.append(item)
    res.append({"_id": eid, "_type": "environment", "parentId": wid, "name": "Base Environment", "data": env})
    res += [{"_id": fid, "_type": "request_group", "parentId": wid, "name": host} for host, fid in folders.items()]
    res += reqs
    return {"_type": "export", "__export_format": 4,
            "__export_date": dt.datetime.now(dt.timezone.utc).isoformat(),
            "__export_source": "api-browser", "resources": res}


# ------------------------------------------------------------------ Python
def _pyname(r, used):
    u = urlparse(r.get("url", ""))
    parts = [p for p in template_path(u.path).split("/") if p]
    words = [re.sub(r"\W+", "_", p.strip("{}")).strip("_").lower() for p in parts[-3:]] or ["root"]
    name = re.sub(r"_+", "_", "%s_%s" % ((r.get("method") or "get").lower(), "_".join(w for w in words if w)))
    if name[0].isdigit():
        name = "_" + name
    base, n = name, 2
    while name in used:
        name, n = "%s_%d" % (base, n), n + 1
    used.add(name)
    return name


def request_to_python(r, session_var="s", include_cookies=True):
    u = urlparse(r.get("url", ""))
    hdrs = {k: v for k, v in _clean(r.get("request_headers")).items()
            if k.lower() not in SKIP_HEADERS and k.lower() != "cookie"}
    lines = ["%s.request(" % session_var, "    %r," % r.get("method"), "    %r," % r.get("url")]
    if hdrs:
        lines.append("    headers=%r," % hdrs)
    cookie = ck.header(r.get("request_headers"), "cookie") if include_cookies else None
    if cookie:
        lines.append("    cookies=%r," % dict(ck.parse_cookie_header(cookie)))
    body = r.get("request_body")
    if body:
        try:
            lines.append("    json=%r," % json.loads(body))
        except ValueError:
            mime = (ck.header(r.get("request_headers"), "content-type") or "")
            if "x-www-form-urlencoded" in mime:
                lines.append("    data=%r," % dict(parse_qsl(body, keep_blank_values=True)))
            else:
                lines.append("    data=%r," % body)
    lines.append(")")
    return "\n".join(lines)


def to_python(records, analysis, name="API Browser Capture"):
    sites = (analysis or {}).get("sites", {})
    used, funcs, seen, cookie_sites = set(), [], set(), OrderedDict()
    for r in records:
        k = _ep(r)
        if k in seen:
            continue
        seen.add(k)
        host = urlparse(r.get("url", "")).hostname or ""
        site = ck.site_of(host)
        if site in sites:
            cookie_sites[site] = OrderedDict((c["name"], c["value"]) for c in sites[site]["cookies"] if not c["expired"])
        fn = _pyname(r, used)
        call = request_to_python(r, include_cookies=False).replace("\n", "\n    ")
        funcs.append('def %s():\n    """%s  (رد مسجل: %s)"""\n    r = %s\n    return r\n'
                     % (fn, k.replace('"', "'"), r.get("status"), call))
    head = ['# -*- coding: utf-8 -*-',
            '"""%s — مولّد من API Browser.' % name,
            '',
            'pip install requests',
            'كل دالة ترسل طلباً كما سُجّل. الكوكيز تحت COOKIES — حدّثها لما تنتهي الجلسة.',
            '"""',
            'import requests',
            '',
            's = requests.Session()',
            'COOKIES = %s' % json.dumps(cookie_sites, ensure_ascii=False, indent=4),
            'for _site, _jar in COOKIES.items():',
            '    for _k, _v in _jar.items():',
            '        s.cookies.set(_k, _v, domain=_site if _site.replace(".", "").isdigit() else "." + _site)',
            '', '']
    tail = ['', 'if __name__ == "__main__":',
            '    # مثال: جرّب أول طلب',
            '    r = %s()' % (_pyname(records[0], set()) if records else "None"),
            '    print(r.status_code)', '    print(r.text[:500])', ''] if records else []
    return "\n".join(head) + "\n\n".join(funcs) + "\n".join(tail)
