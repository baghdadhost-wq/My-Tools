# -*- coding: utf-8 -*-
"""
API Browser - متصفح عادي يسجل طلبات الـ API فقط
------------------------------------------------
- يفتح متصفح حقيقي (Edge الموجود في ويندوز، أو Chromium) وتتصفح فيه بشكل طبيعي.
- الصور والفيديو والخطوط وملفات CSS/JS تُحمَّل وتعمل عادي، لكنها لا تُحفظ.
- يحفظ فقط طلبات الـ API (XHR / fetch / JSON / GraphQL) مع الطلب والرد كاملين.
- الحفظ:
    logs/api_<التاريخ>.jsonl  -> يُكتب مباشرة أثناء التصفح (سطر لكل طلب)
    logs/api_<التاريخ>.har    -> ملف HAR يحتوي الـ API فقط (يُحفظ عند الإغلاق وكل 25 طلب)
                                  يمكن فتحه في Chrome/Edge DevTools > Network > Import
    logs/api_<التاريخ>.postman_collection.json -> استورده في Postman (Import)
    logs/api_<التاريخ>_openapi/<الموقع>.openapi.json -> مستند OpenAPI 3 لكل موقع
                                  (يفتح في Swagger Editor أو Postman أو Insomnia)

الاستخدام:
    python api_browser.py
    python api_browser.py --url https://example.com
    python api_browser.py --only example.com           (سجّل API هذا النطاق فقط)
    python api_browser.py --ignore google-analytics.com doubleclick.net
"""

import argparse
import asyncio
import base64
import datetime as dt
import json
import os
import sys
from urllib.parse import urlparse, parse_qsl

from playwright.async_api import async_playwright

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from exporters import export_all

API_RESOURCE_TYPES = {"xhr", "fetch", "eventsource"}
API_CONTENT_HINTS = ("json", "graphql", "x-protobuf", "grpc", "+xml", "/xml")
TEXT_HINTS = ("json", "text", "xml", "javascript", "graphql", "x-www-form-urlencoded")
MAX_BODY_BYTES = 10 * 1024 * 1024  # 10MB

DEFAULT_IGNORE = [
    "google-analytics.com", "googletagmanager.com", "doubleclick.net",
    "facebook.com/tr", "hotjar.com", "clarity.ms", "sentry.io",
]


def is_api(response, only, ignore):
    req = response.request
    url = req.url
    host = urlparse(url).hostname or ""

    if any(i in url for i in ignore):
        return False
    if only and not any(host == d or host.endswith("." + d) for d in only):
        return False

    if req.resource_type in API_RESOURCE_TYPES:
        return True
    ctype = (response.headers.get("content-type") or "").lower()
    if req.resource_type in ("document", "other") and any(h in ctype for h in API_CONTENT_HINTS):
        return True
    return False


def headers_list(h):
    return [{"name": k, "value": v} for k, v in h.items()]


class Recorder:
    def __init__(self, out_dir, only, ignore):
        os.makedirs(out_dir, exist_ok=True)
        stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        self.jsonl_path = os.path.join(out_dir, f"api_{stamp}.jsonl")
        self.har_path = os.path.join(out_dir, f"api_{stamp}.har")
        self.jsonl = open(self.jsonl_path, "a", encoding="utf-8")
        self.entries = []
        self.only = only
        self.ignore = ignore
        self.tasks = set()

    def on_response(self, response):
        if not is_api(response, self.only, self.ignore):
            return  # صور/فيديو/... تمر بشكل طبيعي بدون حفظ
        t = asyncio.create_task(self.handle(response))
        self.tasks.add(t)
        t.add_done_callback(self.tasks.discard)

    async def handle(self, response):
        req = response.request
        try:
            req_headers = await req.all_headers()
        except Exception:
            req_headers = req.headers
        try:
            resp_headers = await response.all_headers()
        except Exception:
            resp_headers = response.headers

        # جسم الطلب
        post_text = None
        try:
            post_text = req.post_data
        except Exception:
            buf = req.post_data_buffer
            if buf:
                post_text = base64.b64encode(buf).decode()

        # جسم الرد
        ctype = (resp_headers.get("content-type") or "").lower()
        body_text, encoding, size = None, None, 0
        try:
            raw = await response.body()
            size = len(raw)
            if size > MAX_BODY_BYTES:
                body_text = f"<<skipped: {size} bytes>>"
            elif any(h in ctype for h in TEXT_HINTS) or not ctype:
                body_text = raw.decode("utf-8", errors="replace")
            else:
                body_text, encoding = base64.b64encode(raw).decode(), "base64"
        except Exception as e:
            body_text = f"<<body unavailable: {e.__class__.__name__}>>"

        now = dt.datetime.now(dt.timezone.utc).isoformat()
        timing = {}
        try:
            timing = req.timing or {}
        except Exception:
            pass
        total = max(0, timing.get("responseEnd", 0) or 0)

        record = {
            "time": now,
            "method": req.method,
            "url": req.url,
            "type": req.resource_type,
            "status": response.status,
            "request_headers": req_headers,
            "request_body": post_text,
            "response_headers": resp_headers,
            "response_body": body_text,
            "response_encoding": encoding,
            "page": req.frame.url if req.frame else None,
        }
        self.jsonl.write(json.dumps(record, ensure_ascii=False) + "\n")
        self.jsonl.flush()

        content = {"size": size, "mimeType": ctype, "text": body_text or ""}
        if encoding:
            content["encoding"] = encoding
        entry = {
            "startedDateTime": now,
            "time": total,
            "request": {
                "method": req.method,
                "url": req.url,
                "httpVersion": "HTTP/1.1",
                "headers": headers_list(req_headers),
                "queryString": [{"name": k, "value": v}
                                for k, v in parse_qsl(urlparse(req.url).query)],
                "cookies": [],
                "headersSize": -1,
                "bodySize": len(post_text or ""),
            },
            "response": {
                "status": response.status,
                "statusText": response.status_text,
                "httpVersion": "HTTP/1.1",
                "headers": headers_list(resp_headers),
                "cookies": [],
                "content": content,
                "redirectURL": resp_headers.get("location", ""),
                "headersSize": -1,
                "bodySize": size,
            },
            "cache": {},
            "timings": {"send": 0, "wait": total, "receive": 0},
            "_resourceType": req.resource_type,
        }
        if post_text is not None:
            entry["request"]["postData"] = {
                "mimeType": req_headers.get("content-type", ""),
                "text": post_text,
            }
        self.entries.append(entry)

        print(f"[API] {response.status} {req.method} {req.url[:120]}")
        if len(self.entries) % 25 == 0:
            self.save_har()

    def save_har(self):
        har = {"log": {
            "version": "1.2",
            "creator": {"name": "API Browser", "version": "1.0"},
            "pages": [],
            "entries": self.entries,
        }}
        tmp = self.har_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(har, f, ensure_ascii=False, indent=1)
        os.replace(tmp, self.har_path)
        try:
            export_all(self.entries, self.har_path[:-4])
        except Exception as e:
            print("خطأ في تصدير Postman/OpenAPI:", e)

    async def close(self):
        if self.tasks:
            await asyncio.gather(*list(self.tasks), return_exceptions=True)
        self.save_har()
        self.jsonl.close()


async def main():
    ap = argparse.ArgumentParser(description="متصفح يسجل طلبات API فقط")
    ap.add_argument("--url", default="https://www.google.com")
    ap.add_argument("--only", nargs="*", default=[], help="نطاقات فقط (مثال: example.com)")
    ap.add_argument("--ignore", nargs="*", default=[], help="تجاهل روابط تحتوي هذه الكلمات")
    ap.add_argument("--no-default-ignore", action="store_true", help="لا تتجاهل أدوات التتبع")
    ap.add_argument("--out", default="logs")
    ap.add_argument("--profile", default="browser_profile",
                    help="مجلد الملف الشخصي (يحفظ تسجيل الدخول والكوكيز)")
    ap.add_argument("--chromium", action="store_true", help="استخدم Chromium بدل Edge")
    args = ap.parse_args()

    ignore = args.ignore + ([] if args.no_default_ignore else DEFAULT_IGNORE)
    rec = Recorder(args.out, args.only, ignore)

    async with async_playwright() as p:
        launch = dict(user_data_dir=os.path.abspath(args.profile),
                      headless=False, no_viewport=True,
                      args=["--start-maximized"])
        ctx = None
        if not args.chromium:
            try:
                ctx = await p.chromium.launch_persistent_context(channel="msedge", **launch)
            except Exception as e:
                print("Edge غير متاح، سيتم استخدام Chromium:", e)
        if ctx is None:
            ctx = await p.chromium.launch_persistent_context(**launch)

        closed = asyncio.Event()
        ctx.on("response", rec.on_response)
        ctx.on("close", lambda *_: closed.set())

        def watch_page(pg):
            pg.on("close", lambda *_: (not ctx.pages) and closed.set())
        for pg in ctx.pages:
            watch_page(pg)
        ctx.on("page", watch_page)

        page = ctx.pages[0] if ctx.pages else await ctx.new_page()
        await page.goto(args.url)

        print("\nالمتصفح يعمل. تصفح بشكل طبيعي - أغلق النافذة للإنهاء.")
        print("السجل المباشر:", os.path.abspath(rec.jsonl_path))
        print("ملف HAR    :", os.path.abspath(rec.har_path), "\n")

        await closed.wait()
        await rec.close()
        try:
            await ctx.close()
        except Exception:
            pass

    base = rec.har_path[:-4]
    print(f"\nتم حفظ {len(rec.entries)} طلب API في:\n  {rec.har_path}\n  {rec.jsonl_path}"
          f"\n  {base}.postman_collection.json\n  {base}_openapi\\")


if __name__ == "__main__":
    if sys.platform == "win32":
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
