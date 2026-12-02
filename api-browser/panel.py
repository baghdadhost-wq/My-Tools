# -*- coding: utf-8 -*-
"""لوحة الإعدادات — برنامج مستقل عن المتصفح.

    pythonw panel.py                    يفتح اللوحة (الملفات الأخيرة + فتح ملف)
    pythonw panel.py session.apilog     يفتح هذا الملف مباشرة

تفتح بنافذة خاصة بها (Edge بوضع التطبيق، بدون شريط عناوين)، وتُغلق مع النافذة.
تقرأ ملفات .apilog (اللي ينشئها المتصفح عند الإغلاق)، وأيضاً .har و .jsonl.
الحفظ يكتب الملف ويعيد توليد HAR و Postman و OpenAPI والكوكيز بجانبه.
"""

import datetime as dt
import json
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cookies as ck
import exporters as ex
import secure
import settings as cfg
import tools

TOKEN = secrets.token_urlsafe(24)
EXTS = (".apilog", ".jsonl", ".har")
RECENT = os.path.join(HERE, "recent.json")
STATE = {"last_ping": None, "started": time.time(), "initial": None}
PASSWORDS = {}  # كلمات سر الملفات المفتوحة (بالذاكرة فقط، ما تنحفظ)


class Unauthorized(Exception):
    pass


# ------------------------------------------------------------------ files
def out_dir():
    d = cfg.abspath(cfg.load()["out_dir"])
    os.makedirs(d, exist_ok=True)
    return d


def check_path(path, must_exist=True):
    p = os.path.abspath(path or "")
    if not p.lower().endswith(EXTS):
        raise ValueError("نوع ملف غير مدعوم (المدعوم: .apilog و .har و .jsonl)")
    if must_exist and not os.path.isfile(p):
        raise ValueError("الملف غير موجود: %s" % p)
    return p


def base_of(path):
    return os.path.splitext(path)[0]


def is_recording(base):
    lock = ex.session_files(base)["lock"]
    if not os.path.exists(lock):
        return False
    try:
        pid = int(open(lock).read().strip())
    except (OSError, ValueError):
        return False
    if sys.platform == "win32":
        r = subprocess.run(["tasklist", "/FI", "PID eq %d" % pid, "/NH"],
                           capture_output=True, text=True, creationflags=0x08000000)
        alive = str(pid) in r.stdout
    else:
        try:
            os.kill(pid, 0)
            alive = True
        except OSError:
            alive = False
    return alive


def free_path(path):
    """لا نكتب فوق ملف موجود عند التحويل"""
    if not os.path.exists(path):
        return path
    b, e = os.path.splitext(path)
    i = 2
    while os.path.exists("%s_%d%s" % (b, i, e)):
        i += 1
    return "%s_%d%s" % (b, i, e)


def remember(path):
    try:
        items = json.load(open(RECENT, encoding="utf-8"))
    except (OSError, ValueError):
        items = []
    items = [path] + [p for p in items if p != path]
    with open(RECENT, "w", encoding="utf-8") as f:
        json.dump(items[:30], f, ensure_ascii=False, indent=1)


def recent_files():
    seen, out = set(), []
    try:
        extra = json.load(open(RECENT, encoding="utf-8"))
    except (OSError, ValueError):
        extra = []
    d = out_dir()
    found = [os.path.join(d, n) for n in os.listdir(d) if n.endswith(".apilog")]
    # سجل مؤقت بدون ملف نهائي = متصفح شغال الآن، أو انقطع قبل الحفظ
    for n in os.listdir(d):
        if n.endswith(".jsonl") and not os.path.exists(os.path.join(d, n[:-6] + ".apilog")):
            found.append(os.path.join(d, n))
    for p in extra + found:
        p = os.path.abspath(p)
        if p in seen or not os.path.isfile(p):
            continue
        seen.add(p)
        st = os.stat(p)
        item = {"path": p, "name": os.path.basename(p), "dir": os.path.dirname(p),
                "size": st.st_size, "mtime": st.st_mtime,
                "modified": dt.datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M"),
                "kind": os.path.splitext(p)[1][1:], "recording": False, "count": None, "cookies": None}
        if p.endswith(".jsonl"):
            item["recording"] = is_recording(base_of(p))
            with open(p, encoding="utf-8", errors="replace") as f:
                item["count"] = sum(1 for line in f if line.strip())
        elif p.endswith(".apilog") and st.st_size < 50 * 1024 * 1024:
            try:
                item.update(ex.peek_session(p))
            except (ValueError, OSError):
                pass
        out.append(item)
    out.sort(key=lambda x: x["mtime"], reverse=True)
    return out[:40]


def _load(path, password=None):
    """قراءة .apilog (مع كلمة السر المحفوظة بالذاكرة إن وجدت)"""
    pw = password or PASSWORDS.get(path)
    try:
        data = ex.read_session(path, pw)
    except secure.NeedPassword as e:
        raise Unauthorized(json.dumps({"need_password": True, "wrong": e.wrong, "path": path,
                                       "name": os.path.basename(path), "error": str(e)}, ensure_ascii=False))
    if data["encrypted"]:
        PASSWORDS[path] = pw
    return data


def _extra(base):
    f = ex.session_files(base)["extra"]
    try:
        return json.load(open(f, encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _payload(p, records, raw, storage, wss, recording=False, converted=None, encrypted=False, meta=None):
    return {"path": p, "name": os.path.basename(p), "records": records,
            "cookies": ck.analyze(raw, records),  # تحليل جديد حتى يتحدث "المتبقي"
            "storage": storage or {}, "storage_analysis": tools.analyze_storage(storage),
            "websockets": wss or [], "recording": recording, "converted_from": converted,
            "encrypted": encrypted, "meta": meta or {}, "crypto": secure.available()}


def open_file(path, password=None):
    """يرجع الجلسة. ملفات .har و .jsonl تتحول لملف .apilog بجانبها (الأصل يبقى كما هو)."""
    p = check_path(path)
    base = base_of(p)
    low = p.lower()

    if low.endswith(".jsonl") and is_recording(base):
        recs = ex.read_records(base)
        x = _extra(base)
        return _payload(p, recs, ck.derive_from_records(recs), x.get("storage"), x.get("websockets"),
                        recording=True)

    if low.endswith(".apilog"):
        data = _load(p, password)
        remember(p)
        return _payload(p, data.get("records", []), ck.raw_from_analysis(data.get("cookies")),
                        data.get("storage"), data.get("websockets"),
                        encrypted=data["encrypted"], meta=data.get("meta"))

    storage, wss = {}, []
    if low.endswith(".har"):
        with open(p, encoding="utf-8-sig") as f:
            har = json.load(f)
        records, wss = ex.har_to_records(har), ex.har_to_websockets(har)
    else:
        records = ex.read_records(base)
        x = _extra(base)
        storage, wss = x.get("storage") or {}, x.get("websockets") or []
    if not records and not wss:
        raise ValueError("الملف لا يحتوي طلبات")
    cj = ex.session_files(base)["cookies"]
    raw = None
    if os.path.exists(cj):
        try:
            raw = ck.raw_from_analysis(json.load(open(cj, encoding="utf-8")))
        except ValueError:
            pass
    if raw is None:
        raw = ck.derive_from_records(records)
    converted = p
    # ملف HAR الأصلي لا يُكتب فوقه (الملفات المولدة تأخذ اسماً جديداً)
    p = free_path(base + ("_session" if low.endswith(".har") else "") + ".apilog")
    analysis = ck.analyze(raw, records)
    ex.write_session(p, records, analysis, {"converted_from": os.path.basename(converted)}, storage, wss)
    ex.export_all(records, analysis, base_of(p), wss)
    remember(p)
    return _payload(p, records, raw, storage, wss, converted=converted)


def save_file(path, body):
    p = check_path(path)
    if not p.lower().endswith(".apilog"):
        raise ValueError("الحفظ فقط لملفات .apilog")
    old = _load(p)
    records = body.get("records", [])
    storage = body.get("storage", old.get("storage"))
    wss = body.get("websockets", old.get("websockets"))
    analysis = ck.analyze(body.get("cookies", []), records)
    pw = PASSWORDS.get(p) if old["encrypted"] else None
    ex.write_session(p, records, analysis, old.get("meta"), storage, wss, pw)
    if not pw:
        ex.export_all(records, analysis, base_of(p), wss)
    return analysis


def export_file(path, mode):
    p = check_path(path)
    data = _load(p)
    analysis = ck.analyze(ck.raw_from_analysis(data.get("cookies")), data["records"])
    if mode == "shared":
        out = ex.export_shared(data["records"], analysis, base_of(p), data.get("websockets"))
    else:
        ex.export_all(data["records"], analysis, base_of(p), data.get("websockets"))
        out = base_of(p)
    return out


def protect(path, password):
    p = check_path(path)
    if not secure.available():
        raise RuntimeError("التشفير يحتاج مكتبة cryptography — شغّل panel.bat مرة (يثبتها) أو: python -m pip install cryptography")
    if not password or len(password) < 4:
        raise ValueError("كلمة السر قصيرة (4 أحرف على الأقل)")
    data = _load(p)
    ex.write_session(p, data["records"], data.get("cookies"), data.get("meta"),
                     data.get("storage"), data.get("websockets"), password)
    PASSWORDS[p] = password
    ex.remove_exports(base_of(p))  # لا يبقى شيء مكشوف بجانب الملف المشفر


def unprotect(path):
    p = check_path(path)
    data = _load(p)
    ex.write_session(p, data["records"], data.get("cookies"), data.get("meta"),
                     data.get("storage"), data.get("websockets"))
    PASSWORDS.pop(p, None)
    analysis = ck.analyze(ck.raw_from_analysis(data.get("cookies")), data["records"])
    ex.export_all(data["records"], analysis, base_of(p), data.get("websockets"))


def _session_for(path):
    p = check_path(path)
    if p.lower().endswith(".apilog"):
        d = _load(p)
        return {"records": d["records"], "cookies": ck.raw_from_analysis(d.get("cookies")),
                "storage": d.get("storage"), "websockets": d.get("websockets"), "name": os.path.basename(p)}
    d = open_file(p)
    return {"records": d["records"], "cookies": ck.raw_from_analysis(d["cookies"]),
            "storage": d["storage"], "websockets": d["websockets"], "name": d["name"]}


def diff_files(a, b):
    sa, sb = _session_for(a), _session_for(b)
    out = tools.diff(sa, sb)
    out["names"] = {"a": sa["name"], "b": sb["name"]}
    return out


def merge_files(paths, name):
    if len(paths) < 2:
        raise ValueError("اختر ملفين على الأقل")
    sessions = [_session_for(x) for x in paths]
    records, raw, storage, wss = tools.merge(sessions)
    stem = "".join(c if c.isalnum() or c in "._-" else "_" for c in (name or "merged"))[:40] or "merged"
    dest = free_path(os.path.join(out_dir(), "%s_%s.apilog" % (stem, dt.datetime.now().strftime("%Y%m%d_%H%M%S"))))
    analysis = ck.analyze(raw, records)
    ex.write_session(dest, records, analysis, {"merged_from": [s["name"] for s in sessions]}, storage, wss)
    ex.export_all(records, analysis, base_of(dest), wss)
    remember(dest)
    return dest


def apply_to_browser(body):
    """يكتب ملف ينتظر التشغيل القادم للمتصفح بهذا الحساب"""
    s = cfg.load()
    profile = body.get("profile") or s["profile"]
    cookies_ = body.get("cookies") or []
    data = {"cookies": cookies_, "storage": body.get("storage") or {},
            "replace_sites": sorted({ck.site_of(c.get("domain")) for c in cookies_}) if body.get("replace") else [],
            "created": dt.datetime.now().isoformat()}
    with open(cfg.pending_path(profile), "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    return {"profile": profile, "cookies": len(cookies_), "storage": len(data["storage"])}


def delete_file(path):
    p = check_path(path)
    base = base_of(p)
    PASSWORDS.pop(p, None)
    if is_recording(base):
        raise RuntimeError("المتصفح يسجل في هذه الجلسة الآن")
    for k, f in ex.session_files(base).items():
        if os.path.isdir(f):
            shutil.rmtree(f)
        elif os.path.exists(f):
            os.remove(f)


def import_content(name, content):
    """لما يُسحب ملف للنافذة (بدون مسار): ينحفظ نسخة بمجلد السجلات"""
    stem = "".join(c if c.isalnum() or c in "._-" else "_" for c in os.path.splitext(name or "file")[0])[:40]
    ext = os.path.splitext(name or "")[1].lower()
    if ext not in EXTS:
        raise ValueError("نوع ملف غير مدعوم")
    dest = free_path(os.path.join(out_dir(), "imported_%s_%s%s" % (
        dt.datetime.now().strftime("%Y%m%d_%H%M%S"), stem, ext)))
    with open(dest, "w", encoding="utf-8") as f:
        f.write(content.lstrip("﻿"))
    return open_file(dest)["path"]


def pick_file():
    """نافذة اختيار ملف من النظام"""
    result = {}

    def run():
        try:
            import tkinter as tk
            from tkinter import filedialog
            root = tk.Tk()
            root.withdraw()
            root.attributes("-topmost", True)
            result["path"] = filedialog.askopenfilename(
                parent=root, title="فتح جلسة", initialdir=out_dir(),
                filetypes=[("جلسات API Browser", "*.apilog"), ("HAR", "*.har"),
                           ("سجل مؤقت", "*.jsonl"), ("الكل", "*.*")])
            root.destroy()
        except Exception as e:
            result["error"] = str(e)
    t = threading.Thread(target=run)
    t.start()
    t.join()
    if "error" in result:
        raise RuntimeError("تعذر فتح نافذة الاختيار: " + result["error"])
    return result.get("path") or None


def open_folder(path=None):
    d = os.path.dirname(check_path(path)) if path else out_dir()
    if sys.platform == "win32":
        if path:
            subprocess.Popen(["explorer", "/select,", os.path.abspath(path)])
        else:
            os.startfile(d)
    elif sys.platform == "darwin":
        subprocess.Popen(["open", d])
    else:
        subprocess.Popen(["xdg-open", d])


# ------------------------------------------------------------------ window
def find_app_browser():
    cands = []
    for env in ("PROGRAMFILES(X86)", "PROGRAMFILES", "LOCALAPPDATA"):
        root = os.environ.get(env)
        if root:
            cands += [os.path.join(root, "Microsoft", "Edge", "Application", "msedge.exe"),
                      os.path.join(root, "Google", "Chrome", "Application", "chrome.exe")]
    for name in ("msedge", "chrome", "google-chrome", "chromium"):
        w = shutil.which(name)
        if w:
            cands.append(w)
    return next((c for c in cands if os.path.isfile(c)), None)


def open_window(url):
    exe = find_app_browser()
    if exe:
        try:
            subprocess.Popen([exe, "--app=" + url, "--window-size=1380,880",
                              "--user-data-dir=" + os.path.join(HERE, "panel_profile"),
                              "--no-first-run", "--no-default-browser-check"])
            return
        except OSError:
            pass
    webbrowser.open(url)


def watchdog(srv):
    """اللوحة تُغلق لما تتسكر نافذتها (الصفحة ترسل إشارة كل 2 ثانية)"""
    while True:
        time.sleep(3)
        last = STATE["last_ping"]
        if last is None and time.time() - STATE["started"] > 180:
            break
        if last is not None and time.time() - last > 12:
            break
    srv.shutdown()


# ------------------------------------------------------------------ http
class Handler(BaseHTTPRequestHandler):
    server_version = "APIBrowserPanel"

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        if not isinstance(body, (bytes, bytearray)):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def _guard(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        if host not in ("127.0.0.1", "localhost"):
            self._send(403, {"error": "forbidden"})
            return False
        if self.path.startswith("/api/") and self.headers.get("X-Token") != TOKEN:
            self._send(403, {"error": "bad token"})
            return False
        return True

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n).decode("utf-8")) if n else {}

    def _route(self, method):
        if not self._guard():
            return
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        try:
            if method == "GET" and u.path == "/":
                html = open(os.path.join(HERE, "panel.html"), encoding="utf-8").read()
                html = html.replace("__TOKEN__", TOKEN).replace(
                    '"__INITIAL__"', json.dumps(STATE["initial"], ensure_ascii=False))
                return self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")
            if u.path == "/api/ping":
                STATE["last_ping"] = time.time()
                return self._send(200, {"ok": True})
            if u.path == "/api/recent" and method == "GET":
                return self._send(200, {"files": recent_files(), "dir": out_dir()})
            if u.path == "/api/file":
                if method == "GET":
                    return self._send(200, open_file(q.get("path")))
                if method == "POST":
                    return self._send(200, {"ok": True, "cookies": save_file(q.get("path"), self._body())})
                if method == "DELETE":
                    delete_file(q.get("path"))
                    return self._send(200, {"ok": True})
            if u.path == "/api/unlock" and method == "POST":
                b = self._body()
                return self._send(200, open_file(b.get("path"), b.get("password")))
            if u.path == "/api/protect" and method == "POST":
                protect(q.get("path"), self._body().get("password"))
                return self._send(200, {"ok": True})
            if u.path == "/api/unprotect" and method == "POST":
                unprotect(q.get("path"))
                return self._send(200, {"ok": True})
            if u.path == "/api/export" and method == "POST":
                return self._send(200, {"base": export_file(q.get("path"), self._body().get("mode"))})
            if u.path == "/api/replay" and method == "POST":
                b = self._body()
                return self._send(200, tools.replay(b.get("request") or {}, verify=b.get("verify", True),
                                                    follow=b.get("follow", False)))
            if u.path == "/api/diff" and method == "POST":
                b = self._body()
                return self._send(200, diff_files(b.get("a"), b.get("b")))
            if u.path == "/api/merge" and method == "POST":
                b = self._body()
                return self._send(200, {"path": merge_files(b.get("paths") or [], b.get("name"))})
            if u.path == "/api/apply" and method == "POST":
                return self._send(200, apply_to_browser(self._body()))
            if u.path == "/api/python" and method == "POST":
                return self._send(200, {"code": tools.request_to_python(self._body().get("request") or {})})
            if u.path == "/api/pick" and method == "POST":
                return self._send(200, {"path": pick_file()})
            if u.path == "/api/import" and method == "POST":
                b = self._body()
                return self._send(200, {"path": import_content(b.get("name"), b.get("content", ""))})
            if u.path == "/api/settings":
                if method == "GET":
                    return self._send(200, {"settings": cfg.load()})
                if method == "POST":
                    return self._send(200, {"settings": cfg.save(self._body())})
            if u.path == "/api/open-folder" and method == "POST":
                open_folder(q.get("path"))
                return self._send(200, {"ok": True})
            return self._send(404, {"error": "not found"})
        except Unauthorized as e:
            return self._send(401, json.loads(str(e)))
        except (ValueError, RuntimeError, OSError) as e:
            return self._send(400, {"error": str(e)})

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")

    def do_DELETE(self):
        self._route("DELETE")


def main():
    if sys.platform == "win32" and sys.stdout:
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass
    if len(sys.argv) > 1:
        STATE["initial"] = os.path.abspath(sys.argv[1])
    srv = ThreadingHTTPServer(("127.0.0.1", int(os.environ.get("PANEL_PORT", "0"))), Handler)
    url = "http://127.0.0.1:%d/" % srv.server_address[1]
    if sys.stdout:
        print("لوحة الإعدادات:", url)
    if not os.environ.get("PANEL_NO_OPEN"):
        threading.Timer(0.3, open_window, [url]).start()
    if not os.environ.get("PANEL_NO_WATCHDOG"):
        threading.Thread(target=watchdog, args=(srv,), daemon=True).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
