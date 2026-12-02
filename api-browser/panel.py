# -*- coding: utf-8 -*-
"""لوحة التحكم: تفتح بالمتصفح الافتراضي على http://127.0.0.1 (محلي فقط).

- قائمة الجلسات المحفوظة + فتح ملف (jsonl أو har) من أي مكان
- عرض وتعديل وحذف الطلبات، نسخ كـ cURL
- الكوكيز مصنفة (دخول / CSRF / تتبع ...) مع فك JWT، تعديل وحذف ونسخ
- الحفظ يعيد توليد HAR و Postman و OpenAPI والكوكيز تلقائياً
- الإعدادات + زر بدء التصفح
"""

import datetime as dt
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cookies as ck
import exporters as ex
import settings as cfg

TOKEN = secrets.token_urlsafe(24)
ID_RE = re.compile(r"^[\w.\-]+$")
HOST_RE = re.compile(r'"url":\s*"https?://([^/"?:]+)')
BROWSER_PROC = None


def out_dir():
    d = cfg.abspath(cfg.load()["out_dir"])
    os.makedirs(d, exist_ok=True)
    return d


def base_of(sid):
    if not sid or not ID_RE.match(sid):
        raise ValueError("bad id")
    return os.path.join(out_dir(), sid)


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
    if not alive:
        try:
            os.remove(lock)
        except OSError:
            pass
    return alive


def list_sessions():
    out = []
    for name in os.listdir(out_dir()):
        if not name.endswith(".jsonl"):
            continue
        sid = name[:-6]
        path = os.path.join(out_dir(), name)
        hosts, count = {}, 0
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.strip():
                    count += 1
                    m = HOST_RE.search(line[:3000])
                    if m:
                        hosts[m.group(1)] = hosts.get(m.group(1), 0) + 1
        cj = ex.session_files(os.path.join(out_dir(), sid))["cookies"]
        summary = None
        if os.path.exists(cj):
            try:
                summary = json.load(open(cj, encoding="utf-8")).get("summary")
            except ValueError:
                pass
        st = os.stat(path)
        out.append({
            "id": sid,
            "count": count,
            "size": st.st_size,
            "modified": dt.datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M"),
            "mtime": st.st_mtime,
            "hosts": sorted(hosts, key=hosts.get, reverse=True)[:4],
            "cookies": summary,
            "recording": is_recording(os.path.join(out_dir(), sid)),
        })
    out.sort(key=lambda s: s["mtime"], reverse=True)
    return out


def load_session(sid):
    base = base_of(sid)
    records = ex.read_records(base)
    cj = ex.session_files(base)["cookies"]
    analysis = None
    if os.path.exists(cj):
        try:
            analysis = json.load(open(cj, encoding="utf-8"))
            # إعادة التحليل حتى يتحدث "المتبقي" لتاريخ الانتهاء
            analysis = ck.analyze(ck.raw_from_analysis(analysis), records)
        except ValueError:
            analysis = None
    if analysis is None:
        analysis = ck.analyze(ck.derive_from_records(records), records)
    files = {k: os.path.basename(v) for k, v in ex.session_files(base).items() if k != "lock"}
    return {"id": sid, "records": records, "cookies": analysis,
            "recording": is_recording(base), "dir": out_dir(), "files": files}


def save_session(sid, records, raw_cookies):
    base = base_of(sid)
    if is_recording(base):
        raise RuntimeError("الجلسة قيد التسجيل — أغلق المتصفح أولاً")
    ex.write_records(base, records)
    analysis = ck.analyze(raw_cookies, records)
    ex.export_all(records, analysis, base)
    return analysis


def delete_session(sid):
    base = base_of(sid)
    if is_recording(base):
        raise RuntimeError("الجلسة قيد التسجيل")
    for k, p in ex.session_files(base).items():
        if os.path.isdir(p):
            shutil.rmtree(p)
        elif os.path.exists(p):
            os.remove(p)


def import_file(name, content):
    stem = re.sub(r"[^\w.-]", "_", os.path.splitext(os.path.basename(name or "file"))[0])[:40]
    sid = "imported_%s_%s" % (dt.datetime.now().strftime("%Y%m%d_%H%M%S"), stem)
    records, raw = None, None
    text = content.lstrip("﻿")
    try:
        data = json.loads(text)
        if isinstance(data, dict) and "log" in data:
            records = ex.har_to_records(data)
    except ValueError:
        data = None
    if records is None:
        records = []
        for line in text.splitlines():
            line = line.strip()
            if line:
                try:
                    r = json.loads(line)
                except ValueError:
                    raise ValueError("صيغة غير معروفة — افتح ملف .jsonl أو .har")
                if isinstance(r, dict) and "url" in r:
                    records.append(r)
        if not records:
            raise ValueError("الملف لا يحتوي طلبات")
    base = base_of(sid)
    ex.write_records(base, records)
    raw = ck.derive_from_records(records)
    ex.export_all(records, ck.analyze(raw, records), base)
    return sid


def launch_browser():
    global BROWSER_PROC
    if BROWSER_PROC and BROWSER_PROC.poll() is None:
        raise RuntimeError("المتصفح يعمل بالفعل")
    kw = {"cwd": HERE}
    if sys.platform == "win32":
        kw["creationflags"] = subprocess.CREATE_NEW_CONSOLE
    BROWSER_PROC = subprocess.Popen([sys.executable, os.path.join(HERE, "api_browser.py")], **kw)


def open_folder():
    d = out_dir()
    if sys.platform == "win32":
        os.startfile(d)
    elif sys.platform == "darwin":
        subprocess.Popen(["open", d])
    else:
        subprocess.Popen(["xdg-open", d])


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
        # محلي فقط: يمنع المواقع الثانية من الوصول للوحة (DNS rebinding / CSRF)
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
                return self._send(200, html.replace("__TOKEN__", TOKEN).encode("utf-8"),
                                  "text/html; charset=utf-8")
            if u.path == "/api/sessions" and method == "GET":
                return self._send(200, {"sessions": list_sessions(), "dir": out_dir(),
                                        "browser_running": bool(BROWSER_PROC and BROWSER_PROC.poll() is None)})
            if u.path == "/api/session":
                if method == "GET":
                    return self._send(200, load_session(q.get("id")))
                if method == "POST":
                    b = self._body()
                    analysis = save_session(q.get("id"), b.get("records", []), b.get("cookies", []))
                    return self._send(200, {"ok": True, "cookies": analysis})
                if method == "DELETE":
                    delete_session(q.get("id"))
                    return self._send(200, {"ok": True})
            if u.path == "/api/import" and method == "POST":
                b = self._body()
                return self._send(200, {"id": import_file(b.get("name"), b.get("content", ""))})
            if u.path == "/api/settings":
                if method == "GET":
                    return self._send(200, {"settings": cfg.load(), "defaults": cfg.DEFAULTS})
                if method == "POST":
                    return self._send(200, {"settings": cfg.save(self._body())})
            if u.path == "/api/launch" and method == "POST":
                launch_browser()
                return self._send(200, {"ok": True})
            if u.path == "/api/open-folder" and method == "POST":
                open_folder()
                return self._send(200, {"ok": True})
            return self._send(404, {"error": "not found"})
        except (ValueError, RuntimeError, OSError) as e:
            return self._send(400, {"error": str(e)})

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")

    def do_DELETE(self):
        self._route("DELETE")


def main():
    if sys.platform == "win32":
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass
    port = int(os.environ.get("PANEL_PORT", "0"))
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    url = "http://127.0.0.1:%d/" % srv.server_address[1]
    print("لوحة التحكم:", url)
    print("أبقِ هذه النافذة مفتوحة. للإغلاق: Ctrl+C")
    if not os.environ.get("PANEL_NO_OPEN"):
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
