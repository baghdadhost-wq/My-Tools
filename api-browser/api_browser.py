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
import secure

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
        self.storage = {}         # origin -> {"local": {...}, "session": {...}}
        self.websockets = []
        self.profile = s["profile"]

    # ---- أي طلب نشوفه نسجل الموقع (لتصفية الكوكيز عند الإغلاق)
    def on_request(self, request):
        h = urlparse(request.url).hostname
        if h:
            self.visited.add(h)

    def allowed(self, url):
        host = urlparse(url).hostname or ""
        if any(i in url for i in self.ignore):
            return False
        return not self.s["only"] or any(ck.domain_matches(host, d) for d in self.s["only"])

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

    # ---- localStorage / sessionStorage (توكنات كثير من المواقع تنحفظ هنا مو بالكوكيز)
    STORAGE_JS = """() => {
        const dump = (st) => { const o = {}; try { for (let i = 0; i < st.length; i++) {
            const k = st.key(i); if (k.startsWith("__apibrowser_applied_")) continue; const v = st.getItem(k); o[k] = v && v.length > 200000 ? v.slice(0, 200000) : v; } } catch (e) {} return o; };
        let local = {}, session = {};
        try { local = dump(window.localStorage); } catch (e) {}
        try { session = dump(window.sessionStorage); } catch (e) {}
        return {origin: location.origin, local, session};
    }"""

    async def snapshot_storage(self):
        if not self.s["capture_storage"]:
            return
        for pg in list(self.ctx.pages):
            for fr in pg.frames:
                url = fr.url or ""
                if not url.startswith("http") or not self.allowed(url):
                    continue
                try:
                    d = await asyncio.wait_for(fr.evaluate(self.STORAGE_JS), 2)
                except Exception:
                    continue
                if d and d.get("origin") and (d["local"] or d["session"] or d["origin"] in self.storage):
                    self.storage[d["origin"]] = {"local": d["local"], "session": d["session"],
                                                 "updated": dt.datetime.now().strftime("%H:%M:%S")}

    # ---- WebSocket
    def on_websocket(self, ws, page):
        if not self.s["capture_websockets"] or not self.allowed(ws.url):
            return
        entry = {"url": ws.url, "page": page.url, "opened": dt.datetime.now(dt.timezone.utc).isoformat(),
                 "closed": None, "frames": [], "dropped": 0}
        self.websockets.append(entry)
        print("[WS ] %s" % ws.url[:120])

        def add(direction, payload):
            if len(entry["frames"]) >= 5000:
                entry["dropped"] += 1
                return
            binary = isinstance(payload, (bytes, bytearray))
            data = base64.b64encode(payload[:65536]).decode() if binary else payload[:65536]
            entry["frames"].append({"dir": direction, "t": round(time.time(), 3), "binary": binary, "data": data})
        ws.on("framesent", lambda p: add("send", p))
        ws.on("framereceived", lambda p: add("recv", p))
        ws.on("close", lambda *_: entry.update(closed=dt.datetime.now(dt.timezone.utc).isoformat()))

    def write_extra(self):
        """نسخة احتياطية للتخزين و WebSocket أثناء التصفح (لو انقطع البرنامج)"""
        if self.s["encrypt_sessions"]:
            return
        try:
            with open(self.files["extra"], "w", encoding="utf-8") as f:
                json.dump({"storage": self.storage, "websockets": self.websockets}, f, ensure_ascii=False)
        except OSError:
            pass

    async def snapshot_loop(self):
        n = 0
        while True:
            await asyncio.sleep(3)
            await self.browser_cookies()
            await self.snapshot_storage()
            n += 1
            if n % 5 == 0:
                self.write_extra()

    async def export(self, raw_cookies=None):
        if raw_cookies is None:
            raw_cookies = await self.browser_cookies()
        if raw_cookies is None:
            raw_cookies = ck.derive_from_records(self.records)
        analysis = ck.analyze(raw_cookies, self.records)
        if not self.s["encrypt_sessions"]:  # الجلسة المشفرة ما تطلع منها ملفات مكشوفة
            try:
                export_all(self.records, analysis, self.base, self.websockets)
            except Exception as e:
                print("خطأ في التصدير:", e)
        return analysis

    async def close(self, raw_cookies, password=None):
        if self.tasks:
            await asyncio.gather(*list(self.tasks), return_exceptions=True)
        analysis = await self.export(raw_cookies if raw_cookies is not None else ck.derive_from_records(self.records))
        self.jsonl.close()
        meta = {"start_url": self.s["start_url"], "browser": self.s["browser"], "profile": self.profile,
                "visited": sorted(self.visited)[:200]}
        # الملف النهائي: كل الجلسة بملف واحد تفتحه لوحة الإعدادات
        write_session(self.files["apilog"], self.records, analysis, meta,
                      self.storage, self.websockets, password)
        for k in ("jsonl", "lock", "extra"):
            try:
                os.remove(self.files[k])
            except OSError:
                pass
        return analysis


# ---------------------------------------------------------------- تطبيق تعديلات اللوحة على المتصفح
APPLY_STORAGE_JS = """(data) => {
    const d = data[location.origin]; if (!d) return;
    const flag = "__apibrowser_applied_" + data.__stamp;
    try { if (localStorage.getItem(flag)) return; } catch (e) { return; }
    try { for (const [k, v] of Object.entries(d.local || {})) localStorage.setItem(k, v); } catch (e) {}
    try { for (const [k, v] of Object.entries(d.session || {})) sessionStorage.setItem(k, v); } catch (e) {}
    try { localStorage.setItem(flag, "1"); } catch (e) {}
}"""


async def apply_pending(ctx, profile):
    path = cfg.pending_path(profile)
    if not os.path.exists(path):
        return
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return
    good = []
    for c in data.get("cookies", []):
        if not c.get("name") or not c.get("domain"):
            continue
        cc = {"name": c["name"], "value": c.get("value") or "", "domain": c["domain"],
              "path": c.get("path") or "/", "httpOnly": bool(c.get("httpOnly")), "secure": bool(c.get("secure"))}
        try:
            exp = float(c.get("expires") or -1)
            if exp > 0:
                cc["expires"] = exp
        except (TypeError, ValueError):
            pass
        if c.get("sameSite") in ("Strict", "Lax", "None"):
            cc["sameSite"] = c["sameSite"]
        good.append(cc)
    n_ok = 0
    if data.get("replace_sites"):
        # حذف الكوكيز القديمة لهذه المواقع أولاً حتى المحذوف باللوحة ينحذف بالمتصفح
        try:
            keep = [c for c in await ctx.cookies()
                    if not any(ck.site_of(c["domain"]) == s for s in data["replace_sites"])]
            await ctx.clear_cookies()
            if keep:
                await ctx.add_cookies(keep)
        except Exception as e:
            print("تعذر مسح الكوكيز القديمة:", e)
    for c in good:
        try:
            await ctx.add_cookies([c])
            n_ok += 1
        except Exception as e:
            print("تعذر تطبيق الكوكي %s: %s" % (c["name"], e))
    storage = data.get("storage") or {}
    if storage:
        storage["__stamp"] = str(int(time.time()))
        await ctx.add_init_script(script="(%s)(%s)" % (APPLY_STORAGE_JS, json.dumps(storage, ensure_ascii=False)))
    os.replace(path, path + ".applied")
    print("تم تطبيق تعديلات اللوحة: %d كوكي، وتخزين %d موقع." % (n_ok, len(storage) - (1 if storage else 0)))


def ask_password():
    import getpass
    if not secure.available():
        print("\n⚠️ التشفير يحتاج مكتبة cryptography: python -m pip install cryptography")
        print("   سيتم حفظ الجلسة بدون تشفير.")
        return None
    print("\n🔒 تشفير الجلسة مفعّل بالإعدادات.")
    for _ in range(3):
        p1 = getpass.getpass("كلمة السر (لن تظهر أثناء الكتابة، Enter فارغ = بدون تشفير): ")
        if not p1:
            print("   سيتم الحفظ بدون تشفير.")
            return None
        if p1 == getpass.getpass("أعد كتابتها: "):
            return p1
        print("   غير متطابقة، حاول مرة ثانية.")
    print("   سيتم الحفظ بدون تشفير.")
    return None


def choose_profile(s, cli_profile):
    if cli_profile:
        s["profile"] = cli_profile
        return
    profs = s["profiles"]
    if len(profs) < 2 or not sys.stdin or not sys.stdin.isatty():
        return
    print("\nالحسابات:")
    for i, p in enumerate(profs, 1):
        print("  %d) %s%s" % (i, p, "   ← الافتراضي" if p == s["profile"] else ""))
    ans = input("اختر رقم الحساب (Enter = الافتراضي): ").strip()
    if ans.isdigit() and 1 <= int(ans) <= len(profs):
        s["profile"] = profs[int(ans) - 1]


async def main(s):
    rec = Recorder(s)
    async with async_playwright() as p:
        launch = dict(user_data_dir=cfg.profile_path(s), headless=False, no_viewport=True,
                      args=["--start-maximized"])
        ctx = None
        if s["browser"] in ("msedge", "chrome"):
            try:
                ctx = await p.chromium.launch_persistent_context(channel=s["browser"], **launch)
            except Exception as e:
                print("%s غير متاح، سيتم استخدام Chromium: %s" % (s["browser"], e))
        if ctx is None:
            ctx = await p.chromium.launch_persistent_context(**launch)
        rec.ctx = ctx
        await apply_pending(ctx, s["profile"])

        closed = asyncio.Event()
        ctx.on("request", rec.on_request)
        ctx.on("response", rec.on_response)
        ctx.on("close", lambda *_: closed.set())

        def watch_page(pg):
            pg.on("close", lambda *_: (not ctx.pages) and closed.set())
            pg.on("websocket", lambda ws: rec.on_websocket(ws, pg))
        for pg in ctx.pages:
            watch_page(pg)
        ctx.on("page", watch_page)

        page = ctx.pages[0] if ctx.pages else await ctx.new_page()
        try:
            await page.goto(s["start_url"])
        except Exception as e:
            print("تعذر فتح الصفحة الأولى:", e)

        print("\nالمتصفح يعمل (الحساب: %s). تصفح بشكل طبيعي - أغلق النافذة للإنهاء." % s["profile"])
        print("السجل المؤقت:", rec.files["jsonl"], "\n")

        snap = asyncio.ensure_future(rec.snapshot_loop())
        await closed.wait()
        snap.cancel()
        raw = await rec.browser_cookies()  # إن كان المتصفح مسكّر يرجع آخر نسخة
        password = ask_password() if s["encrypt_sessions"] else None
        analysis = await rec.close(raw, password)
        try:
            await ctx.close()
        except Exception:
            pass

    sm = analysis["summary"]
    print("\nتم حفظ %d طلب API و %d كوكي (%d دخول) من %d موقع، تخزين %d موقع، و %d WebSocket." % (
        len(rec.records), sm["cookies"], sm["login"], sm["sites"], len(rec.storage), len(rec.websockets)))
    print("\nملف الجلسة%s (افتحه بلوحة الإعدادات أو انقر عليه نقرتين):" % (" 🔒 مشفر" if password else ""))
    print("   ", rec.files["apilog"])
    if not password and not s["encrypt_sessions"]:
        print("\nوبجانبه: HAR و Postman و Insomnia و OpenAPI و Python و الكوكيز")


def parse_args():
    s = cfg.load()
    ap = argparse.ArgumentParser(description="متصفح يسجل طلبات API فقط")
    ap.add_argument("--url")
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--ignore", nargs="*")
    ap.add_argument("--no-default-ignore", action="store_true")
    ap.add_argument("--out")
    ap.add_argument("--profile", help="مجلد الملف الشخصي")
    ap.add_argument("--account", help="اسم الحساب (من الحسابات بالإعدادات أو جديد)")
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
    choose_profile(s, a.account)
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
