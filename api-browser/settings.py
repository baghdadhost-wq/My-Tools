# -*- coding: utf-8 -*-
"""إعدادات البرنامج (settings.json بجانب الملفات) — تتعدل من لوحة التحكم."""

import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
PATH = os.path.join(HERE, "settings.json")

DEFAULTS = {
    "start_url": "https://www.google.com",
    "only": [],                 # سجّل API هذه المواقع فقط (فارغ = الكل)
    "ignore": [],               # تجاهل الروابط اللي تحتوي هذه الكلمات
    "default_ignore": True,     # تجاهل أدوات التتبع المعروفة
    "browser": "msedge",        # msedge / chrome / chromium
    "record_form_posts": True,  # سجّل إرسال النماذج (تسجيل الدخول التقليدي) حتى لو كان صفحة
    "max_body_mb": 10,
    "out_dir": "logs",
    "profile_dir": "browser_profile",
    "profiles": ["default"],    # الحسابات (كل حساب له ملف شخصي منفصل للمتصفح)
    "profile": "default",       # الحساب المستعمل افتراضياً
    "capture_storage": True,    # حفظ localStorage و sessionStorage
    "capture_websockets": True, # تسجيل رسائل WebSocket
    "encrypt_sessions": False,  # يطلب كلمة سر عند الإغلاق ويشفّر ملف الجلسة
}


def load():
    s = dict(DEFAULTS)
    try:
        with open(PATH, encoding="utf-8") as f:
            s.update({k: v for k, v in json.load(f).items() if k in DEFAULTS})
    except (OSError, ValueError):
        pass
    return s


def save(data):
    s = load()
    for k, v in data.items():
        if k not in DEFAULTS:
            continue
        d = DEFAULTS[k]
        if isinstance(d, bool):
            v = bool(v)
        elif isinstance(d, int):
            v = max(1, int(v))
        elif isinstance(d, list):
            if isinstance(v, str):
                v = [x.strip() for x in v.replace(",", "\n").splitlines() if x.strip()]
            v = [str(x) for x in v]
        else:
            v = str(v).strip() or d
        s[k] = v
    s["profiles"] = [p for i, p in enumerate(s["profiles"]) if p and p not in s["profiles"][:i]] or ["default"]
    if s["profile"] not in s["profiles"]:
        s["profiles"].insert(0, s["profile"])
    with open(PATH, "w", encoding="utf-8") as f:
        json.dump(s, f, ensure_ascii=False, indent=2)
    return s


def abspath(p):
    return p if os.path.isabs(p) else os.path.join(HERE, p)


def safe_name(name):
    import re
    return re.sub(r"[^\w.-]", "_", name or "default")[:40] or "default"


def profile_path(s, name=None):
    """default -> browser_profile ، غيره -> browser_profile-<الاسم>"""
    name = name or s["profile"]
    base = abspath(s["profile_dir"])
    return base if name == "default" else base + "-" + safe_name(name)


def pending_path(name):
    """كوكيز وتخزين تنتظر التطبيق على المتصفح في التشغيل القادم لهذا الحساب"""
    d = os.path.join(HERE, "pending")
    os.makedirs(d, exist_ok=True)
    return os.path.join(d, safe_name(name) + ".json")
