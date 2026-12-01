# api-browser

متصفح للويندوز تتصفح فيه بشكل طبيعي (الصور والفيديو والصفحات تشتغل عادي)، لكنه يحفظ **طلبات الـ API فقط** (XHR / fetch / JSON / GraphQL) ويهمل الباقي.

## التشغيل

1. ثبّت [Python](https://www.python.org/downloads/windows/) وفعّل خيار **Add Python to PATH**.
2. نزّل هذا المجلد وشغّل `start.bat` (أول مرة يثبّت Playwright تلقائياً).
3. يفتح متصفح Edge — تصفح عادي، وأغلق النافذة لما تخلص.

## الملفات الناتجة (داخل `logs`)

| الملف | الاستخدام |
|---|---|
| `api_<التاريخ>.postman_collection.json` | Postman ← Import |
| `api_<التاريخ>_openapi/<الموقع>.openapi.json` | OpenAPI 3 لكل موقع — يفتح في Swagger Editor أو Postman |
| `api_<التاريخ>.har` | DevTools ← Network ← Import |
| `api_<التاريخ>.jsonl` | سجل مباشر، سطر لكل طلب |

في OpenAPI تتحول المعرّفات بالروابط لمتغيرات (`/users/123` ← `/users/{id}`)، ويُستنتج شكل البيانات من الردود، وتُكتشف المصادقة (Bearer / Basic / API Key).

## خيارات

```
start.bat --url https://site.com          يبدأ من هذا الموقع
start.bat --only site.com                 يسجل API هذا الموقع فقط
start.bat --ignore كلمة                   يتجاهل الروابط اللي فيها الكلمة
start.bat --chromium                      Chromium بدل Edge
```

تسجيل الدخول يبقى محفوظاً بمجلد `browser_profile`.

> ⚠️ ملفات `logs` فيها التوكنات والكوكيز الحقيقية — لا تشاركها ولا ترفعها للمستودع (موجودة في `.gitignore`).
