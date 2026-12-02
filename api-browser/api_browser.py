# -*- coding: utf-8 -*-
"""
API Browser - متصفح عادي يسجل طلبات الـ API فقط
------------------------------------------------
- يفتح متصفح حقيقي (Edge الموجود في ويندوز، أو Chrome/Chromium) وتتصفح فيه بشكل طبيعي.
- الصور والفيديو والخطوط وملفات CSS/JS تُحمَّل وتعمل عادي، لكنها لا تُحفظ.
- يحفظ فقط طلبات الـ API (XHR / fetch / JSON / GraphQL) + إرسال النماذج (تسجيل الدخول).
- عند الإغلاق يحفظ كل كوكيز المواقع اللي زرتها (حتى HttpOnly) مصنفة ومحللة.

الملفات (داخل logs):
    api_<التاريخ>.apilog                   ملف الجلسة — يُنشأ عند إغلاق المتصفح وتفتحه لوحة الإعدادات
    api_<التاريخ>.jsonl                    سجل مؤقت أثناء التصفح (يُحذف عند الإغلاق السليم)
    api_<التاريخ>.har                      للـ DevTools
    api_<التاريخ>.postman_collection.json  لـ Postman
    api_<التاريخ>_openapi/<الموقع>.json    OpenAPI 3
    api_<التاريخ>.cookies.json             الكوكيز مصنفة (دخول / CSRF / تتبع ...)
    api_<التاريخ>.cookies.txt              صيغة Netscape لـ curl و wget

الإعدادات من settings.json (تتعدل من لوحة الإعدادات) ويمكن تجاوزها:
    python api_browser.py --url https://example.com --only example.com
"""

import argparse
import asyncio
import base64
import datetime as dt
import json
import os
import sys
import time
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cookies as ck
import settings as cfg
from exporters import export_all, session_files, write_session

from playwright.async_api import async_playwright

API_RESOURCE_TYPES = {"xhr", "fetch", "eventsource"}
API_CONTENT_HINTS = ("json", "graphql", "x-protobuf", "grpc", "+xml", "/xml")
TEXT_HINTS = ("json", "text", "xml", "javascript", "graphql", "x-www-form-urlencoded")

DEFAULT_IGNORE = [
    "google-analytics.com", "googletagmanager.com", "doubleclick.net",
    "facebook.com/tr", "hotjar.com", "clarity.ms", "sentry.io",
]


class Recorder:
    def __init__(self, s):
        self.s = s
        out_dir = cfg.abspath(s["out_dir"])
        os.makedirs(out_dir, exist_ok=True)
        self.base = os.path.join(out_dir, "api_" + dt.datetime.now().strftime("%Y%m%d_%H%M%S"))
        self.files = session_files(self.base)
        self.jsonl = open(self.files["jsonl"], "a", encoding="utf-8")
        with open(self.files["lock"], "w") as f:
            f.write(str(os.getpid()))
        self.records = []
        self.visited = set()
        self.ignore = s["ignore"] + (DEFAULT_IGNORE if s["default_ignore"] else [])
        self.max_body = int(s["max_body_mb"]) * 1024 * 1024
        self.tasks = set()
        self.ctx = None
        self.last_cookies = None  # آخر نسخة — لأن المتصفح بعد الإغلاق ما يعطي كوكيز

    # ---- أي طلب نشوفه نسجل الموقع (لتصفية الكوكيز عند الإغلاق)
    def on_request(self, request):
        h = urlparse(request.url).hostname
        if h:
            self.visited.add(h)

    def is_api(self, response):
        req = response.request
        url = req.url
        host = urlparse(url).hostname or ""
        if any(i in url for i in self.ignore):
            return False
        if self.s["only"] and not any(ck.domain_matches(host, d) for d in self.s["only"]):
            return False
        if req.resource_type in API_RESOURCE_TYPES:
            return True
        ctype = (response.headers.get("content-type") or "").lower()
        if req.resource_type in ("document", "other") and any(h in ctype for h in API_CONTENT_HINTS):
            return True
        if self.s["record_form_posts"] and req.resource_type == "document" and req.method != "GET":
            return True  # تسجيل الدخول بنموذج تقليدي
        return False

    def on_response(self, response):
        if not self.is_api(response):
            return  # صور/فيديو/... تمر بشكل طبيعي بدون حفظ
        t = asyncio.ensure_future(self.handle(response))
        self.tasks.add(t)
        t.add_done_callback(self.tasks.discard)

    async def handle(self, response):
        req = response.request
        try:
            req_headers = await req.all_headers()
        except Exception:
            req_headers = dict(req.headers)
        resp_headers, set_cookies = {}, []
        try:
            for h in await response.headers_array():
                if h["name"].lower() == "set-cookie":
                    set_cookies.append(h["value"])
                else:
                    resp_headers[h["name"]] = h["value"]
        except Exception:
            resp_headers = dict(response.headers)

        post_text = None
        try:
            post_text = req.post_data
        except Exception:
            buf = req.post_data_buffer
            if buf:
                post_text = base64.b64encode(buf).decode()

        ctype = (ck.header(resp_headers, "content-type") or "").lower()
        body_text, encoding, size = None, None, 0
        try:
            raw = await response.body()
            size = len(raw)
            if size > self.max_body:
                body_text = "<<skipped: %d bytes>>" % size
            elif any(h in ctype for h in TEXT_HINTS) or not ctype:
                body_text = raw.decode("utf-8", errors="replace")
            else:
                body_text, encoding = base64.b64encode(raw).decode(), "base64"
        except Exception as e:
            body_text = "<<body unavailable: %s>>" % e.__class__.__name__

        duration = 0
        try:
            duration = max(0, round(req.timing.get("responseEnd", 0) or 0))
        except Exception:
            pass

        rec = {
            "time": dt.datetime.now(dt.timezone.utc).isoformat(),
            "method": req.method,
            "url": req.url,
            "type": req.resource_type,
            "status": response.status,
            "status_text": response.status_text,
            "duration": duration,
            "request_headers": req_headers,
            "request_body": post_text,
            "response_headers": resp_headers,
            "set_cookies": set_cookies,
            "response_body": body_text,
            "response_encoding": encoding,
            "size": size,
            "page": req.frame.url if req.frame else None,
        }
        self.jsonl.write(json.dumps(rec, ensure_ascii=False) + "\n")
        self.jsonl.flush()
        self.records.append(rec)

        mark = " 🍪" if set_cookies else ""
        print("[API] %s %s %s%s" % (response.status, req.method, req.url[:120], mark))
        if len(self.records) % 25 == 0:
            await self.export()

    async def browser_cookies(self):
        try:
            allc = await self.ctx.cookies()
        except Exception:
            return self.last_cookies
        self.last_cookies = [c for c in allc
                             if any(ck.domain_matches(h, c.get("domain")) for h in self.visited)]
        return self.last_cookies

    async def snapshot_loop(self):
        while True:
            await asyncio.sleep(3)
            await self.browser_cookies()

    async def export(self, raw_cookies=None):
        if raw_cookies is None:
            raw_cookies = await self.browser_cookies()
        if raw_cookies is None:
            raw_cookies = ck.derive_from_records(self.records)
        analysis = ck.analyze(raw_cookies, self.records)
        try:
            export_all(self.records, analysis, self.base)
        except Exception as e:
            print("خطأ في التصدير:", e)
        return analysis

    async def close(self, raw_cookies):
        if self.tasks:
            await asyncio.gather(*list(self.tasks), return_exceptions=True)
        analysis = await self.export(raw_cookies if raw_cookies is not None else ck.derive_from_records(self.records))
        self.jsonl.close()
        # الملف النهائي: كل الجلسة بملف واحد تفتحه لوحة الإعدادات
        meta = {"start_url": self.s["start_url"], "browser": self.s["browser"],
                "visited": sorted(self.visited)[:200]}
        write_session(self.files["apilog"], self.records, analysis, meta)
        # السجل المؤقت (للحماية من الانقطاع) ما عاد له حاجة
        for k in ("jsonl", "lock"):
            try:
                os.remove(self.files[k])
            except OSError:
                pass
        return analysis


async def main(s):
    rec = Recorder(s)
    async with async_playwright() as p:
        launch = dict(user_data_dir=cfg.abspath(s["profile_dir"]),
                      headless=False, no_viewport=True, args=["--start-maximized"])
        ctx = None
        if s["browser"] in ("msedge", "chrome"):
            try:
                ctx = await p.chromium.launch_persistent_context(channel=s["browser"], **launch)
            except Exception as e:
                print("%s غير متاح، سيتم استخدام Chromium: %s" % (s["browser"], e))
        if ctx is None:
            ctx = await p.chromium.launch_persistent_context(**launch)
        rec.ctx = ctx

        closed = asyncio.Event()
        ctx.on("request", rec.on_request)
        ctx.on("response", rec.on_response)
        ctx.on("close", lambda *_: closed.set())

        def watch_page(pg):
            pg.on("close", lambda *_: (not ctx.pages) and closed.set())
        for pg in ctx.pages:
            watch_page(pg)
        ctx.on("page", watch_page)

        page = ctx.pages[0] if ctx.pages else await ctx.new_page()
        try:
            await page.goto(s["start_url"])
        except Exception as e:
            print("تعذر فتح الصفحة الأولى:", e)

        print("\nالمتصفح يعمل. تصفح بشكل طبيعي - أغلق النافذة للإنهاء.")
        print("السجل:", rec.files["jsonl"], "\n")

        snap = asyncio.ensure_future(rec.snapshot_loop())
        await closed.wait()
        snap.cancel()
        raw = await rec.browser_cookies()  # إن كان المتصفح مسكّر يرجع آخر نسخة
        analysis = await rec.close(raw)
        try:
            await ctx.close()
        except Exception:
            pass

    sm = analysis["summary"]
    print("\nتم حفظ %d طلب API و %d كوكي (%d دخول) من %d موقع." % (
        len(rec.records), sm["cookies"], sm["login"], sm["sites"]))
    print("\nملف الجلسة (افتحه بلوحة الإعدادات أو انقر عليه نقرتين):")
    print("   ", rec.files["apilog"])
    print("\nوبجانبه: HAR و Postman و OpenAPI و cookies.json و cookies.txt")


def parse_args():
    s = cfg.load()
    ap = argparse.ArgumentParser(description="متصفح يسجل طلبات API فقط")
    ap.add_argument("--url")
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--ignore", nargs="*")
    ap.add_argument("--no-default-ignore", action="store_true")
    ap.add_argument("--out")
    ap.add_argument("--profile")
    ap.add_argument("--browser", choices=["msedge", "chrome", "chromium"])
    ap.add_argument("--chromium", action="store_true")
    a = ap.parse_args()
    if a.url: s["start_url"] = a.url
    if a.only is not None: s["only"] = a.only
    if a.ignore is not None: s["ignore"] = a.ignore
    if a.no_default_ignore: s["default_ignore"] = False
    if a.out: s["out_dir"] = a.out
    if a.profile: s["profile_dir"] = a.profile
    if a.browser: s["browser"] = a.browser
    if a.chromium: s["browser"] = "chromium"
    return s


if __name__ == "__main__":
    if sys.platform == "win32":
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass
    try:
        asyncio.run(main(parse_args()))
    except KeyboardInterrupt:
        pass
