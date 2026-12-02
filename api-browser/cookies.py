# -*- coding: utf-8 -*-
"""تحليل وتنظيم الكوكيز.

لكل كوكي يحدد:
- التصنيف: دخول / ربما دخول / حماية CSRF / تتبع وإعلانات / تفضيلات / أخرى
- درجة ثقة + الأسباب (ليش اعتبرناه كوكي دخول)
- من أي طلب انضبط (Set-Cookie) وكم طلب API أرسله
- تاريخ الانتهاء بشكل مقروء + المتبقي
- فك JWT إن كانت القيمة توكن (المستخدم، تاريخ الانتهاء...)
"""

import base64
import datetime as dt
import json
import re
from collections import Counter, OrderedDict
from urllib.parse import urlparse

TRACKING = re.compile(
    r"^(_ga|_gid|_gat|_gcl|__utm|_fbp|_fbc|fr$|_hj|_clck|_clsk|_uet|ajs_|mp_|amplitude|_pin_|_tt_|"
    r"_scid|ide$|test_cookie$|__gads|__gpi|_dc_gtm|optimizely|_mkto|hubspotutk|__hs|_vwo|_ym|"
    r"_derived_epik|_rdt_|muid$|anonchk$|_cfuvid$|__cf_bm$|cf_clearance$|_parsely)", re.I)
CSRF = re.compile(r"(csrf|xsrf|antiforgery|requestverification)", re.I)
LOGIN_NAME = re.compile(
    r"(sess|^sid$|_sid$|^sid_|auth|token|jwt|login|logged|remember|identity|access|refresh|"
    r"user_?id|^uid$|connect\.sid|phpsessid|jsessionid|asp\.net_sessionid|aspnetcore|"
    r"laravel_session|wordpress_logged_in|_session$|^s$|^sso)", re.I)
PREF = re.compile(
    r"(lang|locale|theme|timezone|^tz$|currency|consent|cookie_?(notice|policy|accept|banner)|"
    r"dark|font|region|country|^gdpr|^ccpa|viewed|visited|seen)", re.I)
LOGIN_URL = re.compile(r"(log_?in|sign_?in|auth|session|token|oauth|password|passwd|otp|verify|2fa|sso|account/enter)", re.I)

CATEGORY_LABELS = {
    "login": "دخول",
    "maybe_login": "ربما دخول",
    "csrf": "حماية CSRF",
    "tracking": "تتبع وإعلانات",
    "preference": "تفضيلات",
    "other": "أخرى",
}
CATEGORY_ORDER = ["login", "maybe_login", "csrf", "other", "preference", "tracking"]
RAW_FIELDS = ("name", "value", "domain", "path", "expires", "httpOnly", "secure", "sameSite")

_SECOND_LEVEL = {"co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "mil", "sch"}


# ------------------------------------------------------------------ helpers
def site_of(host):
    """sub.example.co.uk -> example.co.uk ، .api.site.com -> site.com"""
    host = (host or "").lstrip(".").lower().split(":")[0]
    if re.fullmatch(r"[\d.]+", host) or "." not in host:
        return host
    parts = host.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in _SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def domain_matches(host, domain):
    d = (domain or "").lstrip(".").lower()
    host = (host or "").lower().split(":")[0]
    return host == d or host.endswith("." + d)


def header(headers, name):
    """قراءة header بدون حساسية لحالة الأحرف"""
    name = name.lower()
    for k, v in (headers or {}).items():
        if k.lower() == name:
            return v
    return None


def parse_cookie_header(value):
    out = []
    for part in (value or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            if k.strip():
                out.append((k.strip(), v.strip()))
    return out


def parse_set_cookie(line):
    parts = [p.strip() for p in line.split(";")]
    if not parts or "=" not in parts[0]:
        return None
    name, value = parts[0].split("=", 1)
    c = {"name": name.strip(), "value": value.strip(), "path": "/", "expires": -1,
         "httpOnly": False, "secure": False, "sameSite": ""}
    for a in parts[1:]:
        k, _, v = a.partition("=")
        k = k.strip().lower()
        if k == "domain":
            c["domain"] = v.strip()
        elif k == "path":
            c["path"] = v.strip() or "/"
        elif k == "httponly":
            c["httpOnly"] = True
        elif k == "secure":
            c["secure"] = True
        elif k == "samesite":
            c["sameSite"] = v.strip().capitalize()
        elif k == "max-age":
            try:
                c["expires"] = dt.datetime.now().timestamp() + int(v)
            except ValueError:
                pass
        elif k == "expires" and c["expires"] == -1:
            for fmt in ("%a, %d %b %Y %H:%M:%S GMT", "%a, %d-%b-%Y %H:%M:%S GMT", "%A, %d-%b-%y %H:%M:%S GMT"):
                try:
                    c["expires"] = dt.datetime.strptime(v.strip(), fmt).replace(
                        tzinfo=dt.timezone.utc).timestamp()
                    break
                except ValueError:
                    pass
    return c


def set_cookie_lines(rec):
    lines = rec.get("set_cookies")
    if lines is None:
        raw = header(rec.get("response_headers"), "set-cookie") or ""
        lines = [l for l in raw.split("\n") if l.strip()]
    return lines


def _b64url(s):
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.encode())


def _fmt_ts(ts):
    try:
        return dt.datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M")
    except Exception:
        return None


def _remaining(ts):
    try:
        secs = float(ts) - dt.datetime.now().timestamp()
    except Exception:
        return None, False
    if secs <= 0:
        return "منتهية", True
    days = secs / 86400
    if days >= 365:
        return "باقي %.1f سنة" % (days / 365), False
    if days >= 1:
        return "باقي %d يوم" % days, False
    hours = secs / 3600
    if hours >= 1:
        return "باقي %d ساعة" % hours, False
    return "باقي %d دقيقة" % max(1, secs // 60), False


def decode_jwt(value):
    v = (value or "").strip().strip('"')
    if v.lower().startswith("bearer "):
        v = v[7:]
    parts = v.split(".")
    if len(parts) != 3 or len(v) < 30:
        return None
    try:
        head = json.loads(_b64url(parts[0]))
        payload = json.loads(_b64url(parts[1]))
    except Exception:
        return None
    if not isinstance(head, dict) or "alg" not in head or not isinstance(payload, dict):
        return None
    out = {"header": head, "payload": payload}
    for key in ("exp", "iat", "nbf"):
        if isinstance(payload.get(key), (int, float)):
            out[key + "_text"] = _fmt_ts(payload[key])
    if isinstance(payload.get("exp"), (int, float)):
        out["remaining"], out["expired"] = _remaining(payload["exp"])
    user = {k: payload[k] for k in ("sub", "user_id", "uid", "id", "email", "name",
                                     "username", "preferred_username", "role", "roles")
            if k in payload}
    if user:
        out["user"] = user
    return out


def _looks_random(v):
    v = v or ""
    return len(v) >= 20 and len(set(v)) >= 12


# ------------------------------------------------------------------ analysis
def analyze(raw_cookies, records):
    """raw_cookies: قائمة كوكيز (من المتصفح أو معدّلة باللوحة). records: طلبات الجلسة."""
    sent = Counter()          # (site, name) -> عدد طلبات API اللي أرسلته
    set_by = {}               # (site, name) -> أول طلب ضبطه
    login_requests = []
    for rec in records:
        host = urlparse(rec.get("url", "")).hostname or ""
        site = site_of(host)
        for name, _ in parse_cookie_header(header(rec.get("request_headers"), "cookie")):
            sent[(site, name)] += 1
        body = rec.get("request_body") or ""
        is_login_req = rec.get("method") in ("POST", "PUT") and (
            LOGIN_URL.search(rec.get("url", "")) or re.search(r"pass(word)?|otp", body[:4000], re.I))
        if is_login_req:
            login_requests.append(rec.get("url"))
        for line in set_cookie_lines(rec):
            c = parse_set_cookie(line)
            if c and (site, c["name"]) not in set_by:
                set_by[(site, c["name"])] = {
                    "url": rec.get("url"), "method": rec.get("method"),
                    "status": rec.get("status"), "login_request": bool(is_login_req),
                }

    sites = {}
    for raw in raw_cookies:
        c = {k: raw.get(k) for k in RAW_FIELDS}
        c["value"] = c["value"] or ""
        c["path"] = c["path"] or "/"
        c["expires"] = -1 if c["expires"] in (None, "") else c["expires"]
        site = site_of(c["domain"])
        name = c["name"] or ""
        score, reasons = 0, []

        jwt = decode_jwt(c["value"])
        sb = set_by.get((site, name))
        n_sent = sent.get((site, name), 0)

        if TRACKING.search(name):
            category = "tracking"
            reasons.append("اسم معروف لأدوات التتبع أو الإعلانات")
        elif CSRF.search(name):
            category = "csrf"
            reasons.append("توكن حماية CSRF — بعض الطلبات ترفض بدونه")
        else:
            if sb and sb["login_request"]:
                score += 5
                reasons.append("انضبط من طلب تسجيل الدخول: %s" % sb["url"])
            if LOGIN_NAME.search(name):
                score += 3
                reasons.append("الاسم يدل على جلسة أو توكن")
            if jwt:
                score += 3
                reasons.append("القيمة توكن JWT")
            if c.get("httpOnly"):
                score += 1
                reasons.append("HttpOnly (مخفي عن جافاسكربت — عادة للجلسات)")
            if _looks_random(c["value"]):
                score += 1
                reasons.append("قيمة عشوائية طويلة")
            if n_sent >= 3:
                score += 1
                reasons.append("أُرسل مع %d طلب API" % n_sent)
            if PREF.search(name) and not LOGIN_NAME.search(name) and not jwt:
                category = "preference"
                reasons.insert(0, "اسم يدل على إعدادات أو موافقة الكوكيز")
            elif score >= 5:
                category = "login"
            elif score >= 3:
                category = "maybe_login"
            else:
                category = "other"

        exp = c["expires"]
        if exp is None or float(exp) <= 0:
            c["expires_text"], c["expired"] = "جلسة (ينتهي بإغلاق المتصفح)", False
        else:
            rem, expired = _remaining(exp)
            c["expires_text"], c["expired"] = "%s (%s)" % (_fmt_ts(exp), rem), expired

        c.update({
            "site": site,
            "category": category,
            "category_label": CATEGORY_LABELS[category],
            "score": score,
            "reasons": reasons,
            "sent_count": n_sent,
            "set_by": sb,
            "jwt": jwt,
        })
        sites.setdefault(site, []).append(c)

    out_sites = OrderedDict()
    total_login = 0
    def site_rank(item):
        site, cs = item
        best = min(CATEGORY_ORDER.index(c["category"]) for c in cs)
        return (best, site)
    for site, cs in sorted(sites.items(), key=site_rank):
        cs.sort(key=lambda c: (CATEGORY_ORDER.index(c["category"]), -c["score"], c["name"]))
        login = [c for c in cs if c["category"] in ("login", "maybe_login")]
        total_login += sum(1 for c in cs if c["category"] == "login")
        out_sites[site] = {
            "count": len(cs),
            "login_names": [c["name"] for c in login],
            "cookie_header": "; ".join("%s=%s" % (c["name"], c["value"]) for c in cs if not c["expired"]),
            "login_cookie_header": "; ".join(
                "%s=%s" % (c["name"], c["value"]) for c in cs
                if c["category"] in ("login", "maybe_login", "csrf") and not c["expired"]),
            "cookies": cs,
        }

    return {
        "generated": dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "summary": {
            "sites": len(out_sites),
            "cookies": sum(s["count"] for s in out_sites.values()),
            "login": total_login,
            "login_requests": login_requests[:20],
        },
        "sites": out_sites,
    }


def raw_from_analysis(analysis):
    out = []
    for s in (analysis or {}).get("sites", {}).values():
        for c in s.get("cookies", []):
            out.append({k: c.get(k) for k in RAW_FIELDS})
    return out


def derive_from_records(records):
    """للجلسات المستوردة أو القديمة: استخراج الكوكيز من الـ headers نفسها."""
    found = OrderedDict()
    for rec in records:
        u = urlparse(rec.get("url", ""))
        host = u.hostname or ""
        for name, value in parse_cookie_header(header(rec.get("request_headers"), "cookie")):
            key = (site_of(host), name)
            prev = found.get(key, {})
            found[key] = dict(prev, name=name, value=value,
                              domain=prev.get("domain", host), path=prev.get("path", "/"),
                              expires=prev.get("expires", -1), httpOnly=prev.get("httpOnly", False),
                              secure=prev.get("secure", u.scheme == "https"),
                              sameSite=prev.get("sameSite", ""))
        for line in set_cookie_lines(rec):
            c = parse_set_cookie(line)
            if c:
                c.setdefault("domain", host)
                found[(site_of(c["domain"]), c["name"])] = c
    return list(found.values())


def to_netscape(analysis):
    lines = ["# Netscape HTTP Cookie File", "# صالح لـ curl -b و wget --load-cookies وإضافات المتصفح", ""]
    for s in analysis.get("sites", {}).values():
        for c in s["cookies"]:
            dom = c["domain"] or ""
            exp = c["expires"]
            exp = 0 if exp is None or float(exp) <= 0 else int(float(exp))
            prefix = "#HttpOnly_" if c.get("httpOnly") else ""
            lines.append("\t".join([
                prefix + dom, "TRUE" if dom.startswith(".") else "FALSE", c["path"] or "/",
                "TRUE" if c.get("secure") else "FALSE", str(exp), c["name"], c["value"]]))
    return "\n".join(lines) + "\n"
