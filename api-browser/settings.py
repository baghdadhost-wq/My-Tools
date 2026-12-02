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
    with open(PATH, "w", encoding="utf-8") as f:
        json.dump(s, f, ensure_ascii=False, indent=2)
    return s


def abspath(p):
    return p if os.path.isabs(p) else os.path.join(HERE, p)
