from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
import subprocess
import zipfile
import io
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4
from contextlib import contextmanager
from dotenv import load_dotenv

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from starlette.middleware.sessions import SessionMiddleware


ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / ".env")
DATA_DIR = Path(os.environ.get("RUKN_DATA_DIR", ROOT / "data")).resolve()
UPLOAD_DIR = DATA_DIR / "private_uploads"
DB_PATH = DATA_DIR / "rukn.sqlite3"
DATA_DIR.mkdir(parents=True, exist_ok=True)
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

APP_ENV = os.environ.get("APP_ENV", "development").lower()
RELEASE_VERSION = "2026.12.06-mobile-ready"
IS_PRODUCTION = APP_ENV == "production"
SECRET_KEY = os.environ.get("SESSION_SECRET", "")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "").strip().lower()
ENABLE_LIVE_CHECKOUT = False  # Release gate: external integrations and security approval outstanding.
ALLOW_TEST_ORDERS = os.environ.get("ALLOW_TEST_ORDERS", "0") == "1" and not IS_PRODUCTION
MAX_UPLOAD_BYTES = 20 * 1024 * 1024
ALLOWED_UPLOADS = {".pdf", ".doc", ".docx", ".png", ".jpg", ".jpeg"}
MIME_BY_EXT = {
    ".pdf": {"application/pdf"},
    ".doc": {"application/msword", "application/octet-stream"},
    ".docx": {"application/vnd.openxmlformats-officedocument.wordprocessingml.document", "application/zip", "application/octet-stream"},
    ".png": {"image/png"},
    ".jpg": {"image/jpeg"},
    ".jpeg": {"image/jpeg"},
}

app = FastAPI(title="Rukn Alwasata", docs_url=None, redoc_url=None, openapi_url=None)
if not SECRET_KEY:
    # Development-only key. Production startup is rejected below.
    SECRET_KEY = secrets.token_urlsafe(48)
app.add_middleware(
    SessionMiddleware,
    secret_key=SECRET_KEY,
    session_cookie="rukn_session",
    max_age=8 * 60 * 60,
    same_site="strict",
    https_only=IS_PRODUCTION,
)


@contextmanager
def db():
    con = sqlite3.connect(DB_PATH, timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


with db() as con:
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("CREATE TABLE IF NOT EXISTS app_state (id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL)")
    con.execute("CREATE TABLE IF NOT EXISTS rate_hits (bucket TEXT NOT NULL, ip_hash TEXT NOT NULL, ts INTEGER NOT NULL)")
    con.execute("CREATE INDEX IF NOT EXISTS rate_hits_lookup ON rate_hits(bucket,ip_hash,ts)")
    con.execute("CREATE INDEX IF NOT EXISTS rate_hits_expiry ON rate_hits(ts)")


def get_state() -> dict[str, Any] | None:
    with db() as con:
        row = con.execute("SELECT body FROM app_state WHERE id=1").fetchone()
    return json.loads(row["body"]) if row else None


with db() as con:
    con.execute("CREATE TABLE IF NOT EXISTS owner_security (id INTEGER PRIMARY KEY CHECK(id=1), username TEXT NOT NULL, password_hash TEXT NOT NULL, version TEXT NOT NULL)")

def owner_security(con=None):
    if con is None:
        with db() as c:return owner_security(c)
    row=con.execute("SELECT * FROM owner_security WHERE id=1").fetchone()
    return dict(row) if row else {"username":os.environ.get("ADMIN_USERNAME","7112959300"),"password_hash":"","version":""}

def owner_password_valid(password,security):
    stored=security["password_hash"]
    if stored:return hmac.compare_digest(password_hash(password,stored.split(":")[0]),stored)
    return hmac.compare_digest(password.encode(),ADMIN_PASSWORD.encode())

def auth_version():
    sec=owner_security()
    base=ADMIN_EMAIL+"\0"+ADMIN_PASSWORD
    if sec["version"]:base+="\0"+sec["version"]
    return hmac.new(SECRET_KEY.encode(),base.encode(),hashlib.sha256).hexdigest()

PERMS = {"orders_assigned", "orders_all", "quote", "status", "assign", "notes", "documents", "staff_manage"}
DEPTS = {"printing", "student", "government", "stationery"}
with db() as con:
    con.execute("CREATE TABLE IF NOT EXISTS team (email TEXT PRIMARY KEY, name TEXT NOT NULL, password TEXT NOT NULL, role TEXT NOT NULL, perms TEXT NOT NULL, department TEXT NOT NULL, phone TEXT NOT NULL, active INTEGER NOT NULL, version TEXT NOT NULL)")
    con.execute("CREATE TABLE IF NOT EXISTS team_sessions (id TEXT PRIMARY KEY, email TEXT NOT NULL, expires INTEGER NOT NULL)")

with db() as con:
    con.execute("CREATE TABLE IF NOT EXISTS customers (id TEXT PRIMARY KEY, login TEXT UNIQUE NOT NULL, password TEXT NOT NULL, created INTEGER NOT NULL)")
    con.execute("CREATE TABLE IF NOT EXISTS customer_sessions (id TEXT PRIMARY KEY, customer_id TEXT NOT NULL REFERENCES customers(id), expires INTEGER NOT NULL)")

def password_hash(password, salt=None):
    salt = salt or secrets.token_hex(16)
    return salt + ':' + hashlib.pbkdf2_hmac('sha256',password.encode(),bytes.fromhex(salt),600000).hex()

def migrate_owner_credentials():
    # Explicit, one-time operator reset. Never store plaintext in SQLite or Git.
    username=os.environ.get("ADMIN_USERNAME","").strip()
    password=os.environ.get("OWNER_RESET_PASSWORD","")
    reset_id=os.environ.get("OWNER_RESET_ID","").strip()
    if not reset_id:return
    if not re.fullmatch(r"[0-9]{6,20}",username) or not 8<=len(password)<=256:
        raise RuntimeError("Invalid owner reset configuration")
    with db() as con:
        con.execute("BEGIN IMMEDIATE")
        con.execute("CREATE TABLE IF NOT EXISTS owner_reset_history (id TEXT PRIMARY KEY)")
        if con.execute("SELECT 1 FROM owner_reset_history WHERE id=?",(reset_id,)).fetchone():return
        con.execute("INSERT INTO owner_security VALUES(1,?,?,?) ON CONFLICT(id) DO UPDATE SET username=excluded.username,password_hash=excluded.password_hash,version=excluded.version",(username,password_hash(password),secrets.token_hex(32)))
        con.execute("INSERT INTO owner_reset_history VALUES(?)",(reset_id,))

migrate_owner_credentials()

def team_public(row):
    return {**{k:row[k] for k in ('email','name','role','department','phone','active')},'permissions':json.loads(row['perms'])}

def actor(request, con=None):
    if request.session.get('admin')=='owner' and request.session.get('auth_version')==auth_version():
        return {'email':ADMIN_EMAIL,'name':'مالك النظام','role':'owner','permissions':sorted(PERMS)}
    if con is None:
        with db() as c:return actor(request,c)
    row=con.execute('SELECT team.* FROM team JOIN team_sessions USING(email) WHERE team_sessions.id=? AND expires>? AND active=1',(request.session.get('team_session',''),int(time.time()))).fetchone()
    if not row:raise HTTPException(401,'يلزم تسجيل الدخول للإدارة.')
    return team_public(row)

def permits(a,p):return a['role']=='owner' or p in a['permissions']
def order_visible(a,o):return permits(a,'orders_all') or (permits(a,'orders_assigned') and o.get('assignedTo')==a['email'])
def require_admin(request: Request) -> None:
    if request.session.get("admin") != "owner" or request.session.get("auth_version") != auth_version():
        raise HTTPException(status_code=401, detail="يلزم تسجيل الدخول للإدارة.")


def verify_origin(request: Request) -> None:
    origin = request.headers.get("origin")
    if request.headers.get("sec-fetch-site") in {"cross-site", "same-site"}:
        raise HTTPException(status_code=403, detail="مصدر الطلب غير مسموح.")
    if origin:
        # Same-origin only. Keep the site and API on the same host.
        from urllib.parse import urlsplit
        parsed = urlsplit(origin)
        if parsed.netloc.lower() != request.url.netloc.lower():
            raise HTTPException(status_code=403, detail="مصدر الطلب غير مسموح.")


def rate_limit(request: Request, bucket: str, limit: int, window_seconds: int) -> None:
    ip = request.client.host if request.client else "unknown"
    ip_hash = hashlib.sha256(("rukn-rate:" + ip).encode()).hexdigest()
    now = int(time.time())
    with db() as con:
        con.execute("BEGIN IMMEDIATE")
        con.execute("DELETE FROM rate_hits WHERE ts < ?", (now - 86400,))
        count = con.execute(
            "SELECT COUNT(*) AS n FROM rate_hits WHERE bucket=? AND ip_hash=? AND ts>=?",
            (bucket, ip_hash, now - window_seconds),
        ).fetchone()["n"]
        if count >= limit:
            raise HTTPException(status_code=429, detail="وصلت إلى حد الإرسال المؤقت. حاول لاحقًا.")
        con.execute("INSERT INTO rate_hits(bucket,ip_hash,ts) VALUES(?,?,?)", (bucket, ip_hash, now))


def safe_text(value: str, name: str, max_length: int) -> str:
    cleaned = value.strip()
    if not cleaned or len(cleaned) > max_length:
        raise HTTPException(status_code=422, detail=f"تحقق من حقل {name}.")
    return cleaned


def normalize_phone(value: str) -> str:
    digits = "٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹"
    western = "01234567890123456789"
    value = value.translate(str.maketrans(digits, western))
    phone = re.sub(r"[\s()-]", "", value)
    if not re.fullmatch(r"(?:\+?966|0)?5\d{8}", phone):
        raise HTTPException(status_code=422, detail="أدخل رقم جوال سعودي صحيحًا.")
    if phone.startswith("+966"):
        phone = "0" + phone[4:]
    elif phone.startswith("966"):
        phone = "0" + phone[3:]
    elif phone.startswith("5"):
        phone = "0" + phone
    return phone


def empty_state() -> dict[str, Any]:
    return {"settings": {}, "calcRates": {}, "services": [], "cart": [], "orders": [], "staff": [], "auditLogs": [], "inquiries": [], "adminSession": None}


def update_state(mutator) -> dict[str, Any]:
    with db() as con:
        con.execute("BEGIN IMMEDIATE")
        row = con.execute("SELECT body FROM app_state WHERE id=1").fetchone()
        state = json.loads(row["body"]) if row else empty_state()
        mutator(state)
        body = json.dumps(state, ensure_ascii=False, separators=(",", ":"))
        con.execute("INSERT INTO app_state(id,body) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body", (body,))
    return state


def find_order(state: dict[str, Any], ref: str, mobile: str) -> dict[str, Any] | None:
    normalized_ref = ref.strip().upper()
    return next((o for o in state.get("orders", []) if str(o.get("ref", "")).upper() == normalized_ref and o.get("mobile") == mobile), None)


def public_order(order: dict[str, Any]) -> dict[str, Any]:
    allowed = ("ref", "servicesSummary", "status", "priceQuote", "turnaround", "customerNote", "priceApproved", "approvedAt", "createdAt", "quoteVersion", "department", "paymentPreference", "paymentStatus")
    return {key: order.get(key) for key in allowed}


def validate_upload(upload: UploadFile | None) -> tuple[str | None, str | None]:
    if upload is None or not upload.filename:
        return None, None
    suffix = Path(upload.filename).suffix.lower()
    if suffix not in ALLOWED_UPLOADS:
        raise HTTPException(status_code=415, detail="صيغة المرفق غير مسموحة.")
    if upload.content_type not in MIME_BY_EXT[suffix]:
        raise HTTPException(status_code=415, detail="نوع الملف لا يطابق امتداده.")
    content = upload.file.read(MAX_UPLOAD_BYTES + 1)
    if not content or len(content) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="حجم المرفق يجب ألا يتجاوز 20MB.")
    signatures = {
        ".pdf": content.startswith(b"%PDF-"),
        ".png": content.startswith(b"\x89PNG\r\n\x1a\n"),
        ".jpg": content.startswith(b"\xff\xd8\xff"),
        ".jpeg": content.startswith(b"\xff\xd8\xff"),
        ".doc": content.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"),
        ".docx": content.startswith(b"PK\x03\x04"),
    }
    if not signatures[suffix]:
        raise HTTPException(status_code=415, detail="تعذر التحقق من محتوى الملف.")
    if suffix == ".docx":
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as z:
                entries = z.infolist()
                names = {x.filename for x in entries}
                if len(entries)>2000 or sum(x.file_size for x in entries)>100*1024*1024 or not {"[Content_Types].xml","word/document.xml"} <= names or any("vbaproject" in n.lower() or n.startswith("/") or ".." in n.split("/") for n in names):
                    raise ValueError("unsafe archive")
        except (zipfile.BadZipFile, ValueError):
            raise HTTPException(415, "ملف Word غير صالح أو غير مسموح.")
    if IS_PRODUCTION:
        raise HTTPException(503, "رفع ملفات العملاء معطل حتى اعتماد فحص الملفات والتخزين.")
    file_id = uuid4().hex
    dest = UPLOAD_DIR / file_id
    dest.write_bytes(content)
    display_name = Path(upload.filename.replace("\\", "/")).name
    display_name = "".join(ch for ch in display_name if ord(ch) >= 32 and ord(ch) != 127)[:180] or "attachment"
    return file_id, display_name


@app.middleware("http")
async def security_headers(request: Request, call_next):
    if IS_PRODUCTION and (len(os.environ.get("SESSION_SECRET", "")) < 32 or len(ADMIN_PASSWORD) < 16 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", ADMIN_EMAIL)):
        return JSONResponse({"detail": "إعدادات الخادم السرية غير مكتملة."}, status_code=503)
    raw_length = request.headers.get("content-length")
    if raw_length and raw_length.isdigit() and int(raw_length) > MAX_UPLOAD_BYTES + 2 * 1024 * 1024:
        return JSONResponse({"detail": "حجم الطلب أكبر من الحد المسموح."}, status_code=413)
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        try:
            verify_origin(request)
        except HTTPException as exc:
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if IS_PRODUCTION:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; worker-src 'self' blob: https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self' https://cdn.jsdelivr.net; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self' https://wa.me"
    if request.url.path.startswith("/api/") or request.url.path.startswith("/admin"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
    response.headers["X-Robots-Tag"] = "noindex, nofollow"
    return response


def render_portal(admin: bool = False, request: Request = None):
    # Separate server-rendered page layouts; keep shared DOM for legacy JS.
    html = (ROOT / "index.html").read_text(encoding="utf-8")
    if admin:
        html = re.sub(r"<title>.*?</title>", "<title>غرفة الإدارة | شركة ركن الوسطى</title>", html, count=1)
        html = html.replace("<body>", '<body class="admin-page"><header class="admin-portal-header"><div class="container admin-portal-bar"><div><strong>شركة ركن الوسطى</strong><small>غرفة الإدارة والتحكم</small></div><a class="btn btn-outline btn-sm" href="/">موقع العملاء</a></div></header><div hidden inert aria-hidden="true" id="customer-layout">', 1)
        html = html.replace('  <section id="admin-section"', '  </div><section id="admin-section"', 1)
        html = html.replace('  <footer>', '  <div hidden inert aria-hidden="true"><footer>', 1)
        html = html.replace('  <!-- Toast -->', '  </div><!-- Toast -->', 1)
        html = html.replace('</head>', """<style>
        .admin-page {background:#f6f7f9;color:#111827;padding-bottom:0;--ink-primary:#111827}
        .admin-portal-header{background:white;border-bottom:1px solid #e5e7eb}
        .admin-portal-bar{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:16px}
        .admin-portal-bar strong{font-size:19px;color:#851f20;display:block}
        .admin-portal-bar small{display:block;color:#4b5563}
        .admin-page #admin-section{min-height:calc(100vh - 90px);padding:32px 0}
        .admin-page #admin-login-box{margin:24px auto;width:100%;padding:24px}
        .admin-page .admin-shell{color:#111827}
        .admin-page .section-head{text-align:center}
        .admin-page .mobile-bottom-nav{display:none!important}
        </style></head>""", 1)
    else:
        html = html.replace('id="admin-section" class="section"', 'id="admin-section" class="section" hidden inert aria-hidden="true"', 1)
        # The customer landing page has no visible staff login links.
        html = re.sub(r'<button class="btn btn-primary btn-sm" onclick="openAdminSection\(\)">\s*الإدارة\s*</button>', '', html, count=1)
        html = re.sub(r'<button type="button" onclick="openAdminSection\(\)">الإدارة</button>', '', html, count=1)
    html = html.replace('width=device-width, initial-scale=1.0', 'width=device-width, initial-scale=1.0, user-scalable=yes, maximum-scale=5.0',1)
    if not admin:
        html=html.replace("maximum-scale=5.0","maximum-scale=5.0, viewport-fit=cover",1)
        html=html.replace("</head>", '<link rel="apple-touch-icon" href="/icons/192.png"><style>body{padding-bottom:calc(72px + env(safe-area-inset-bottom,0px))}.top-header{padding-top:env(safe-area-inset-top,0px)}.mobile-bottom-nav{padding-bottom:env(safe-area-inset-bottom,0px)}</style></head>',1)
        html=html.replace("</footer>",'<nav style="padding:16px;text-align:center"><a href="/privacy">سياسة الخصوصية / Privacy</a> · <a href="/terms">شروط الاستخدام / Terms</a> · <a href="/account-deletion">حذف الحساب / Delete account</a></nav></footer>',1)
        html = html.replace("</head>", '<link rel="manifest" href="/manifest.json"><meta name="theme-color" content="#851f20"><style>:root{--ink-primary:#111827}</style></head>',1)
        schema={"@context":"https://schema.org","@type":"LocalBusiness","name":"شركة ركن الوسطى للخدمات والطباعة الرقمية","address":{"@type":"PostalAddress","addressLocality":"Riyadh","addressCountry":"SA"},"url":site_origin(request)}
        html=html.replace("</head>",'<script type="application/ld+json">'+json.dumps(schema,ensure_ascii=False)+'</script></head>',1)
    html=html.replace('location.pathname!=="/admin"','!location.pathname.startsWith("/admin")').replace('location.pathname === "/admin"','location.pathname.startsWith("/admin")')
    html=html.replace('payload.append("cart_items",JSON.stringify(state.cart.map(x=>x.pricing)));','payload.append("cart_items",JSON.stringify(state.cart.map(x=>x.pricing))); const lp=window.ruknLoyaltyPoints||0; if(lp){payload.append("loyalty_points",String(lp)); const sig=JSON.stringify([lp,state.cart,fullName,mobile,details,selectedSrv,document.getElementById("order-department").value,document.getElementById("order-payment").value]); if(window.ruknOrderSignature!==sig){window.ruknOrderSignature=sig;window.ruknOrderKey=crypto.randomUUID();} payload.append("idempotency_key",window.ruknOrderKey); }',1)
    html=html.replace('const orderRecord = result.order;', 'const orderRecord = result.order; window.ruknLoyaltyPoints=0; window.ruknOrderSignature=null;',1)
    html=html.replace('categoryLabel: catMap[cat],','categoryLabel: document.getElementById("adm-srv-cat").selectedOptions[0].textContent,',1)
    assets='<script src="/portal-config.js"></script><script src="/preview-features.js"></script>'
    if not admin:assets+='<script src="/print-tools.js"></script>'
    html=html.replace("</body>",assets+'<script src="/official-settings.js"></script></body>',1)
    html=html.replace("</head>","<style>\n:root{--ink-primary:#111827;--ink-secondary:#374151;--ink-muted:#4b5563}\nbody{color:#111827;overflow-wrap:anywhere}\ninput,textarea,select{max-width:100%;color:#111827}\nbutton,a,input,select,textarea{touch-action:manipulation}\nbutton:focus-visible,a:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible{outline:3px solid #a05a21;outline-offset:3px}\n.service-card,.panel-card,.admin-shell,.header-actions{min-width:0}\n.service-card,.panel-card{overflow-wrap:anywhere}\n.table-wrap{overflow-x:auto;max-width:100%}\n.header-actions{flex-wrap:wrap;gap:8px}\n.rukn-chat-launcher{position:fixed;inset-inline-end:16px;bottom:calc(24px + env(safe-area-inset-bottom,0px));z-index:45;border-radius:999px;min-height:44px;max-width:calc(100vw - 32px);box-shadow:0 4px 16px #11182725}\n@media(max-width:900px){.rukn-chat-launcher{bottom:calc(100px + env(safe-area-inset-bottom,0px))}}\n@media(max-width:640px){.admin-page #admin-login-box{padding:16px}.admin-page .container{max-width:100%}.panel-card{padding:14px}.header-actions .btn{white-space:normal}.service-card .btn{min-height:44px}input,textarea,select{font-size:16px}.admin-page .admin-shell{overflow-x:auto}}\n</style>"+"</head>",1)
    if not admin:html=html.replace("</footer>",official_footer()+"</footer>",1)
    return HTMLResponse(html, headers={"Cache-Control": "no-store"})


@app.get("/", response_class=HTMLResponse)
def home(request:Request):
    return render_portal(request=request)


def admin_login_page(error="", status=200):
    from html import escape
    message=escape(str(error))
    hidden="" if message else " hidden"
    return HTMLResponse("""<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,user-scalable=yes,maximum-scale=5"><title>غرفة الإدارة | ركن الوسطى</title><style>
    *{box-sizing:border-box}body{margin:0;font-family:Arial,sans-serif;background:#f6f7f9;color:#111827;line-height:1.7}header{background:white;padding:18px;border-bottom:1px solid #ddd;color:#851f20;font-weight:bold}main{max-width:460px;margin:48px auto;padding:24px;background:white;border:1px solid #ddd;border-radius:16px}label{display:block;margin-top:12px}input,button{width:100%;font:inherit;padding:12px;border:1px solid #aaa;border-radius:8px}button{background:#851f20;color:white;border:0;margin-top:20px;cursor:pointer}button:disabled{opacity:.7}#login-error{background:#fef2f2;color:#991b1b;border:1px solid #fca5a5;padding:12px;border-radius:8px}a{color:#851f20} [hidden]{display:none!important}@media(max-width:500px){main{margin:24px 16px}}
    </style></head><body><header>شركة ركن الوسطى للخدمات والطباعة الرقمية</header><main><h1>غرفة الإدارة</h1><p>تسجيل دخول المالك والموظفين</p><div id="login-error" role="alert" aria-live="assertive" """+hidden+""">"""+message+"""</div><form id="admin-login-form" method="post" action="/admin/sign-in"><label for="admin-email-input">اسم المستخدم الرقمي أو البريد الإلكتروني</label><input id="admin-email-input" name="email" type="text" autocomplete="username" required maxlength="254"><label for="admin-passcode-input">كلمة المرور</label><input id="admin-passcode-input" name="password" type="password" autocomplete="current-password" required maxlength="256"><button id="admin-login-submit" type="submit">دخول لوحة الإدارة</button></form><p><a href="/">موقع العملاء</a></p></main></body></html>""",status_code=status,headers={"Cache-Control":"no-store"})

@app.get("/admin", response_class=HTMLResponse)
def admin_page(request:Request):
    try:actor(request)
    except HTTPException:return admin_login_page()
    return render_portal(admin=True,request=request)

@app.post("/admin/sign-in")
async def admin_native_login(request:Request):
    try:
        await admin_login(request)
    except HTTPException as e:
        return admin_login_page(e.detail,e.status_code)
    return RedirectResponse("/admin",status_code=303)

@app.get("/admin-login.js")
def admin_login_asset():
    return Response(ADMIN_LOGIN_JS,media_type="application/javascript",headers={"Cache-Control":"no-store"})

ADMIN_LOGIN_JS = r"""
(()=>{
const form=document.getElementById('admin-login-form'),error=document.getElementById('login-error'),button=document.getElementById('admin-login-submit');
if(!form||!error||!button)return;
form.addEventListener('submit',async event=>{
 event.preventDefault();if(button.disabled)return;
 error.hidden=true;button.disabled=true;button.textContent='جاري التحقق...';
 const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),20000);
 try{
 const response=await fetch('/api/admin/login',{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:form.elements.email.value.trim(),password:form.elements.password.value}),signal:controller.signal});
 const data=await response.json().catch(()=>({}));
 if(!response.ok||!data.authenticated)throw Error(typeof data.detail==='string'?data.detail:'تعذر تسجيل الدخول ('+response.status+')');
 const check=await fetch('/api/admin/session',{credentials:'same-origin',cache:'no-store',signal:controller.signal});
 const session=await check.json();
 if(!check.ok||!session.authenticated)throw Error('لم تُحفظ جلسة الدخول. تأكد من السماح بملفات تعريف الارتباط.');
 form.elements.password.value='';location.replace('/admin');
 }catch(e){error.textContent=e.name==='AbortError'?'انتهت مهلة الاتصال. حاول مجدداً.':(e.message||'تعذر الاتصال بالخادم');error.hidden=false;error.scrollIntoView({block:'nearest'});}
 finally{clearTimeout(timer);button.disabled=false;button.textContent='دخول لوحة الإدارة'}
});
})();
"""

@app.get("/api/catalog")
def catalog():
    state = get_state()
    if not state:
        return {"catalog": None, "testOrders": ALLOW_TEST_ORDERS, "liveCheckout": False}
    settings = state.get("settings", {})
    allowed = {k: settings[k] for k in ("brandName","brandSub","copyright","whatsapp","supportPhone","catalogNotice","departmentContacts") if k in settings}
    if "departmentContacts" in allowed:
        contacts={}
        with db() as c:
            for k,v in allowed['departmentContacts'].items():
                row=c.execute('SELECT * FROM team WHERE email=? AND department=? AND active=1',(v.get('employeeEmail',''),k)).fetchone()
                if row and 'orders_assigned' in json.loads(row['perms']) and row['phone']:contacts[k]={'phone':row['phone'],'name':row['name']}
                else:contacts[k]={}
        allowed['departmentContacts']=contacts
    return {"catalog": {"settings": allowed, "calcRates": state.get("calcRates", {}), "services": [{k:v for k,v in x.items() if k in {"id","category","categoryLabel","domain","title","desc","prep","price","turnaround","enabled","isCalculatorTrigger","title_en","desc_en","prep_en"}} for x in state.get("services", []) if x.get("enabled") is True]}, "testOrders": ALLOW_TEST_ORDERS, "liveCheckout": False}

def customer_actor(request, con):
    return con.execute('SELECT customers.id,login FROM customers JOIN customer_sessions ON customers.id=customer_sessions.customer_id WHERE customer_sessions.id=? AND expires>?',(request.session.get('customer_session',''),int(time.time()))).fetchone()

def customer_login_value(value):
    v=str(value).strip().lower()
    if '@' in v:
        if len(v)>254 or not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+',v):raise HTTPException(422,'Invalid email')
        return v
    return normalize_phone(v)

@app.get('/account')
def account_page():return FileResponse(ROOT/'account.html',media_type='text/html')

@app.get('/account.js')
def account_script():return FileResponse(ROOT/'account.js',media_type='application/javascript')

@app.post('/api/customer/register')
@app.post('/api/customer/login')
async def customer_login(request:Request):
    if not ALLOW_TEST_ORDERS:raise HTTPException(503,'Test accounts disabled')
    rate_limit(request,'customer-auth',12,900)
    body=await request.json();login=customer_login_value(body.get('login',''));pw=body.get('password','')
    if not isinstance(pw,str) or not 12<=len(pw)<=256:raise HTTPException(422,'Password: 12–256 characters')
    register=request.url.path.endswith('/register')
    with db() as c:
        c.execute('BEGIN IMMEDIATE');row=c.execute('SELECT * FROM customers WHERE login=?',(login,)).fetchone()
        if register:
            if body.get('consent') is not True:raise HTTPException(422,'Test consent required')
            if row:raise HTTPException(409,'Account unavailable')
            cid=secrets.token_hex(16);c.execute('INSERT INTO customers VALUES(?,?,?,?)',(cid,login,password_hash(pw),int(time.time())))
        else:
            stored=row['password'] if row else password_hash('dummy','0'*32)
            if not hmac.compare_digest(password_hash(pw,stored.split(':')[0]),stored) or not row:raise HTTPException(401,'Invalid credentials')
            cid=row['id']
        c.execute('DELETE FROM customer_sessions WHERE expires<=? OR id=?',(int(time.time()),request.session.get('customer_session','')))
        token=secrets.token_urlsafe(32);c.execute('INSERT INTO customer_sessions VALUES(?,?,?)',(token,cid,int(time.time())+28800));request.session['customer_session']=token
    return {'ok':True,'verified':False}

@app.get('/api/customer/session')
def customer_session(request:Request):
    with db() as c:row=customer_actor(request,c)
    if not row:raise HTTPException(401,'Sign in required')
    return {'login':row['login'],'verified':False,'orders':[public_order(o) for o in (get_state() or empty_state()).get('orders',[]) if o.get('customerId')==row['id']]}

@app.post('/api/customer/logout')
def customer_logout(request:Request):
    with db() as c:c.execute('DELETE FROM customer_sessions WHERE id=?',(request.session.pop('customer_session',''),))
    return {'ok':True}

def cart_estimate(items,state):
    if not isinstance(items,list) or len(items)>30:raise HTTPException(422,'Invalid cart')
    rates=state.get('calcRates',{});total=Decimal(0);unknown=0;result=[]
    for item in items:
        if not isinstance(item,dict):raise HTTPException(422,'Invalid item')
        amount=None
        if item.get('kind')=='print':
            size,color,sides,finish,mode=(item.get(k) for k in ('size','color','sides','finishing','finishMode'))
            pages,copies=item.get('pages'),item.get('copies')
            if size not in ('A3','A4','A5') or color not in ('bw','color') or sides not in ('single','double') or finish not in ('none','thermal','spiral','staple','punch') or mode not in ('per_copy','per_batch') or type(pages)!=int or type(copies)!=int or not 1<=pages<=10000 or not 1<=copies<=1000:raise HTTPException(422,'Invalid print options')
            try:
                rate=Decimal(str(rates[size+'_'+color]));factor=Decimal(str(rates['doubleDiscount'])) if sides=='double' else Decimal(1);fee=Decimal(0) if finish=='none' else Decimal(str(rates['finishing'][finish]));amount=(rate*pages*copies*factor+fee*(copies if mode=='per_copy' else 1)).quantize(Decimal('.01'),rounding=ROUND_HALF_UP)
            except (KeyError,InvalidOperation,TypeError,ValueError):amount=None
        elif item.get('kind')=='service':
            srv=next((x for x in state.get('services',[]) if x.get('id')==item.get('id') and x.get('enabled') is True),None)
            if not srv:raise HTTPException(422,'Service unavailable')
            try:amount=Decimal(str(srv.get('price',''))).quantize(Decimal('.01'),rounding=ROUND_HALF_UP)
            except (InvalidOperation,ValueError):amount=None
        else:raise HTTPException(422,'Unknown item type')
        if amount is not None and (not amount.is_finite() or amount<0 or amount>1000000):raise HTTPException(422,'Invalid amount')
        if amount is None:unknown+=1
        else:total+=amount
        result.append({'amount':str(amount) if amount is not None else None})
    return {'items':result,'knownSubtotal':str(total.quantize(Decimal('.01'))),'unpricedCount':unknown,'total':str(total.quantize(Decimal('.01'))) if not unknown else None,'currency':'SAR','binding':False}

@app.post('/api/cart/estimate')
async def estimate_cart(request:Request):
    rate_limit(request,'cart',120,60)
    body=await request.json();return cart_estimate(body.get('items'),get_state() or empty_state())

@app.get("/healthz")
def healthz():
    with db() as con:
        if con.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise HTTPException(503, "Database integrity check failed")
    return {"ok": True, "release": RELEASE_VERSION, "mode": "restricted-preview", "liveCheckout": False}


@app.get("/api/admin/session")
def admin_session(request: Request):
    try:return {"authenticated":True,**actor(request)}
    except HTTPException:return {"authenticated":False}


@app.post("/api/admin/login")
async def admin_login(request: Request):
    if not ADMIN_PASSWORD or not ADMIN_EMAIL:
        raise HTTPException(status_code=503, detail="لم تُضبط كلمة مرور الإدارة على الخادم.")
    rate_limit(request, "login", 8, 15 * 60)
    try:
        if "application/json" in request.headers.get("content-type",""):
            body=await request.json()
        else:
            body=dict(await request.form())
    except Exception:raise HTTPException(400,"بيانات الدخول غير صالحة.")
    if not isinstance(body,dict):raise HTTPException(400,"بيانات الدخول غير صالحة.")
    supplied = str(body.get("password", ""))[:256]
    email = str(body.get("email", "")).strip().lower()[:254]
    security=owner_security()
    owner_name=hmac.compare_digest(email.encode(),ADMIN_EMAIL.encode()) or hmac.compare_digest(email.encode(),security["username"].encode())
    if not (owner_name and owner_password_valid(supplied,security)):
        with db() as con:
            con.execute('BEGIN IMMEDIATE')
            row=con.execute('SELECT * FROM team WHERE email=? AND active=1',(email,)).fetchone()
            stored=row['password'] if row else password_hash('dummy','0'*32)
            try:valid=hmac.compare_digest(password_hash(supplied,stored.split(':')[0]),stored)
            except (ValueError,TypeError):valid=False
            if not row or not valid:raise HTTPException(401,'بيانات الدخول غير صحيحة.')
            token=secrets.token_urlsafe(32)
            con.execute('DELETE FROM team_sessions WHERE expires<=?',(int(time.time()),))
            con.execute('INSERT INTO team_sessions VALUES(?,?,?)',(token,email,int(time.time())+28800))
            request.session.clear();request.session['team_session']=token
            return {'authenticated':True,**team_public(row)}
    request.session.clear()
    request.session["admin"] = "owner"
    request.session["auth_version"] = auth_version()
    return {"authenticated": True, **actor(request)}


@app.post("/api/admin/logout")
def admin_logout(request: Request):
    verify_origin(request)
    with db() as con:con.execute('DELETE FROM team_sessions WHERE id=?',(request.session.get('team_session',''),))
    request.session.clear()
    return {"ok": True}


@app.get("/api/admin/state")
def admin_get_state(request: Request):
    a=actor(request); state=get_state()
    if a['role']=='owner':return {'state':state}
    state=state or empty_state();state['orders']=[o.copy() for o in state.get('orders',[]) if order_visible(a,o)]
    for o in state['orders']:
        if not permits(a,'documents'):o.pop('attachmentId',None);o.pop('attachmentName',None)
    state['inquiries']=[];state['auditLogs']=[];state['staff']=[];state['settings']={};state['calcRates']={};state['services']=[]
    return {'state':state}


@app.put("/api/admin/state")
async def admin_put_state(request: Request):
    require_admin(request)
    try:
        incoming = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="بيانات الحالة غير صالحة.") from exc
    if not isinstance(incoming, dict) or len(json.dumps(incoming)) > 2_000_000:
        raise HTTPException(status_code=413, detail="حجم بيانات الإدارة أكبر من الحد المسموح.")
    incoming["adminSession"] = None
    incoming["cart"] = []
    for k in ("settings", "calcRates"):
        if not isinstance(incoming.get(k), dict):raise HTTPException(422, "Invalid settings")
    if not isinstance(incoming.get("services"), list) or any(not isinstance(x,dict) or not isinstance(x.get("id"),str) for x in incoming["services"]):raise HTTPException(422,"Invalid service catalog")
    contacts=incoming["settings"].get("departmentContacts",{})
    if not isinstance(contacts,dict) or set(contacts)-{"printing","student","government","stationery"}:raise HTTPException(422,"Invalid department")
    for v in contacts.values():
        if not isinstance(v,dict):raise HTTPException(422,"Invalid department contact")
        if v.get("phone"):v["phone"]=normalize_phone(str(v["phone"]))
    rates=incoming["calcRates"]
    try:
        nums=[Decimal(str(rates[k])) for k in ("A4_bw","A4_color","A3_bw","A3_color","A5_bw","A5_color","doubleDiscount")]+[Decimal(str(v)) for v in rates.get("finishing",{}).values()]
        if any(not x.is_finite() or x<0 or x>100000 for x in nums) or not 0<=Decimal(str(rates["doubleDiscount"]))<=1:raise ValueError()
    except (KeyError,InvalidOperation,ValueError,AttributeError):raise HTTPException(422,"Invalid print rates")
    # The single server-managed administrator is configured outside the browser.
    incoming["staff"] = []
    with db() as con:
        con.execute("BEGIN IMMEDIATE")
        row = con.execute("SELECT body FROM app_state WHERE id=1").fetchone()
        old = json.loads(row["body"]) if row else empty_state()
        incoming["orders"]=old.get("orders",[])
        incoming["inquiries"]=old.get("inquiries",[])
        incoming["auditLogs"]=old.get("auditLogs",[])[:1000]
        incoming["auditLogs"].insert(0,{"time":datetime.now(timezone.utc).isoformat(),"actor":"owner","action":"Catalog/settings updated"})
        con.execute(
            "INSERT INTO app_state(id,body) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body",
            (json.dumps(incoming, ensure_ascii=False, separators=(",", ":")),),
        )
    return {"ok": True}


@app.post("/api/orders")
async def create_order(
    request: Request,
    name: str = Form(...),
    mobile: str = Form(...),
    services_summary: str = Form(...),
    details: str = Form(...),
    attachment: UploadFile | None = File(default=None),
    department: str = Form(default=""),
    payment_preference: str = Form(default="quote"),
    consent: str = Form(default=""),
    cart_items: str = Form(default="[]"),
    loyalty_points: int = Form(default=0),
    idempotency_key: str = Form(default=""),
):
    if not ALLOW_TEST_ORDERS:raise HTTPException(503,"الطلبات الحقيقية غير مفعلة؛ الموقع في مرحلة الاختبار.")
    if consent != "yes":raise HTTPException(422,"يلزم الموافقة على إشعار الاختبار والخصوصية.")
    if department not in {"printing","student","government","stationery"} or payment_preference not in {"quote","cod","bank","mada","applepay","visa","mastercard"}:raise HTTPException(422,"Invalid department or payment preference")
    rate_limit(request, "order", 20, 60 * 60)
    customer = safe_text(name, "الاسم", 120)
    phone = normalize_phone(mobile)
    summary = safe_text(services_summary, "الخدمة", 1200)
    detail = safe_text(details, "التفاصيل", 5000)
    try: structured=json.loads(cart_items)
    except ValueError:raise HTTPException(422,"Invalid cart")
    if not 0<=loyalty_points<=100000000:raise HTTPException(422,"Invalid points")
    if loyalty_points and not re.fullmatch(r"[a-zA-Z0-9-]{16,80}",idempotency_key):raise HTTPException(422,"Idempotency key required")
    attachment_id, attachment_name = validate_upload(attachment)
    ref = "RW-" + datetime.now(timezone.utc).strftime("%Y%m%d") + "-" + secrets.token_hex(16).upper()
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    record = {
        "ref": ref, "name": customer, "mobile": phone, "servicesSummary": summary,
        "details": detail, "status": "تم استلام الطلب", "priority": "عادي",
        "priceQuote": "عرض سعر بعد المراجعة", "turnaround": "يُحدّد بعد المراجعة",
        "customerNote": "تم استلام طلبك بنجاح وجاري مراجعته من فريق العمل.",
        "internalNote": "", "priceApproved": False, "approvedAt": None,
        "createdAt": now, "attachmentId": attachment_id, "attachmentName": attachment_name,
        "department": department, "paymentPreference": payment_preference, "paymentStatus":"unpaid", "quoteVersion":0, "consentAt":now,
    }
    fingerprint=hashlib.sha256(json.dumps([customer,phone,summary,detail,department,payment_preference,structured,loyalty_points],ensure_ascii=False,sort_keys=True).encode()).hexdigest()
    reused=False
    def mutate(state, con):
        nonlocal record,reused
        account=customer_actor(request,con)
        record['customerId']=account['id'] if account else None
        if loyalty_points and not account:raise HTTPException(401,"Sign in required")
        if loyalty_points:
            prior=con.execute("SELECT ref,fingerprint FROM loyalty_redemptions WHERE customer_id=? AND request_key=?",(account["id"],idempotency_key)).fetchone()
            if prior:
                if prior["fingerprint"]!=fingerprint:raise HTTPException(409,"Request key already used")
                existing=next((o for o in state.get("orders",[]) if o["ref"]==prior["ref"]),None)
                if not existing:raise HTTPException(409,"Previous order unavailable")
                record=existing;reused=True;return
        record['cartEstimate']=cart_estimate(structured,state) if structured else None
        if loyalty_points:
            estimate=record["cartEstimate"]
            if not estimate or estimate["total"] is None:raise HTTPException(422,"Priced cart required")
            savings=(Decimal(loyalty_points)/Decimal(100)).quantize(Decimal(".01"))
            if savings>Decimal(estimate["total"]):raise HTTPException(422,"Points exceed cart total")
            changed=con.execute("UPDATE loyalty_wallet SET points=points-? WHERE customer_id=? AND points>=?",(loyalty_points,account["id"],loyalty_points))
            if changed.rowcount!=1:raise HTTPException(422,"Insufficient points")
            con.execute("INSERT INTO loyalty_redemptions VALUES(?,?,?,?,?)",(account["id"],idempotency_key,ref,fingerprint,loyalty_points))
            record["loyaltyPoints"]=loyalty_points
            record["loyaltyDiscount"]=str(savings)
            record["netEstimate"]=str(Decimal(estimate["total"])-savings)
        # A department has one explicitly designated active specialist; never assign by guessing.
        target=state.get('settings',{}).get('departmentContacts',{}).get(department,{}).get('employeeEmail','')
        row=con.execute('SELECT * FROM team WHERE email=? AND active=1 AND department=?',(target,department)).fetchone()
        record['assignedTo']=target if row and json.loads(row['perms']) and 'orders_assigned' in json.loads(row['perms']) else None
        state.setdefault("orders", []).insert(0, record)
        state.setdefault("auditLogs", []).insert(0, {"time": now, "actor": "النظام", "action": "استلام طلب جديد " + ref})
    try:
        with db() as con:
            con.execute("BEGIN IMMEDIATE")
            row=con.execute("SELECT body FROM app_state WHERE id=1").fetchone()
            state=json.loads(row["body"]) if row else empty_state()
            mutate(state,con)
            if not reused:
                con.execute("INSERT INTO app_state VALUES(1,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body",(json.dumps(state,ensure_ascii=False,separators=(",",":")),))
    except Exception:
        if attachment_id:(UPLOAD_DIR / attachment_id).unlink(missing_ok=True)
        raise
    if reused and attachment_id:(UPLOAD_DIR / attachment_id).unlink(missing_ok=True)
    return {"order": {**public_order(record),"mobile":phone,"loyaltyPoints":record.get("loyaltyPoints",0),"loyaltyDiscount":record.get("loyaltyDiscount","0.00")}}


@app.post("/api/orders/track")
async def track_order(request: Request):
    rate_limit(request, "track", 60, 60 * 60)
    body = await request.json()
    ref = safe_text(str(body.get("ref", "")), "الرقم المرجعي", 64).upper()
    phone = normalize_phone(str(body.get("mobile", "")))
    state = get_state() or empty_state()
    found = find_order(state, ref, phone)
    if not found:
        raise HTTPException(status_code=404, detail="لم يتم العثور على طلب مطابق للبيانات المدخلة.")
    return {"order": public_order(found)}


@app.post("/api/orders/approve")
async def approve_price(request: Request):
    rate_limit(request, "order_action", 20, 60 * 60)
    body = await request.json()
    ref = safe_text(str(body.get("ref", "")), "الرقم المرجعي", 64)
    phone = normalize_phone(str(body.get("mobile", "")))
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    result = {"order": None}
    def mutate(state):
        order = find_order(state, ref, phone)
        if order:
            if order.get("priceApproved") or order.get("status") != "تم تحديد السعر والتفاصيل" or order.get("priceQuote") == "عرض سعر بعد المراجعة" or body.get("quoteVersion") != order.get("quoteVersion",0):
                return
            order["priceApproved"] = True
            order["approvedAt"] = now
            result["order"] = order
            state.setdefault("auditLogs", []).insert(0, {"time": now, "actor": "العميل", "action": "موافقة على سعر الطلب " + ref})
    update_state(mutate)
    if not result["order"]:
        state = get_state() or empty_state()
        order = find_order(state, ref, phone)
        if order:
            raise HTTPException(status_code=409, detail="لم يتم اعتماد السعر بعد من الإدارة.")
        raise HTTPException(status_code=404, detail="لم يتم العثور على طلب مطابق.")
    return {"ok": True, "order": public_order(result["order"])}


@app.post("/api/orders/cancel-request")
async def cancel_request(request: Request):
    rate_limit(request, "order_action", 20, 60 * 60)
    body = await request.json()
    ref = safe_text(str(body.get("ref", "")), "الرقم المرجعي", 64)
    phone = normalize_phone(str(body.get("mobile", "")))
    result = {"order": None, "completed": False}
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    def mutate(state):
        order = find_order(state, ref, phone)
        if not order:
            return
        if "مكتمل" in str(order.get("status", "")):
            result["completed"] = True
            return
        note = order.get("customerNote", "")
        order["customerNote"] = (note + " | " if note else "") + "أفاد العميل برغبته في تعديل أو إلغاء الطلب قبل التنفيذ."
        order["priority"] = "مستعجل"
        result["order"] = order
        state.setdefault("auditLogs", []).insert(0, {"time": now, "actor": "العميل", "action": "طلب تعديل أو إلغاء " + ref})
    update_state(mutate)
    if result["completed"]:
        raise HTTPException(status_code=409, detail="الطلب مكتمل؛ تواصل مع الإدارة لطلب المساعدة.")
    if not result["order"]:
        raise HTTPException(status_code=404, detail="لم يتم العثور على طلب مطابق.")
    return {"ok": True, "order": public_order(result["order"])}


@app.get('/api/admin/assignees')
def assignees(request:Request,ref:str):
    with db() as c:
        a=actor(request,c)
        if not permits(a,'assign'):raise HTTPException(403,'Permission denied')
        order=next((o for o in (get_state() or empty_state()).get('orders',[]) if o.get('ref')==ref and order_visible(a,o)),None)
        if not order:raise HTTPException(404,'Order not found')
        return {'assignees':[{'email':r['email'],'name':r['name']} for r in c.execute('SELECT * FROM team WHERE active=1 AND department=?',(order.get('department'),)) if 'orders_assigned' in json.loads(r['perms'])]}

@app.post("/api/admin/order-update")
async def admin_order_update(request: Request):
    a=actor(request)
    body=await request.json(); ref=str(body.get("ref","")); field=body.get("field"); val=body.get("value")
    if field not in {"status","priority","priceQuote","turnaround","customerNote","internalNote","assignedTo"} or not isinstance(val,str) or len(val)>2000:raise HTTPException(422,"Invalid order update")
    def mutate(state):
        order=next((o for o in state.get("orders",[]) if o.get("ref")==ref),None)
        if not order:raise HTTPException(404,"Order not found")
        with db() as c:
            current=actor(request,c)
            if not order_visible(current,order):raise HTTPException(404,'Order not found')
            needed={'status':'status','priceQuote':'quote','assignedTo':'assign'}.get(field,'notes')
            if not permits(current,needed):raise HTTPException(403,'Permission denied')
            if field=='assignedTo' and val:
                row=c.execute('SELECT * FROM team WHERE email=? AND active=1',(val,)).fetchone()
                if not row or row['department']!=order.get('department') or 'orders_assigned' not in json.loads(row['perms']):raise HTTPException(422,'Invalid specialist')
        if field=="status":
            statuses=["تم استلام الطلب","تم تحديد السعر والتفاصيل","قيد التنفيذ","جاهز للتسليم / مكتمل"]
            old=order.get("status")
            if val not in statuses or old not in statuses or statuses.index(val)-statuses.index(old) not in (0,1):raise HTTPException(409,"Invalid status transition")
            if val==statuses[1] and order.get("priceQuote")=="عرض سعر بعد المراجعة":raise HTTPException(409,"Set quote first")
            if val==statuses[2] and not order.get("priceApproved"):raise HTTPException(409,"Customer approval required")
        if field=="priceQuote" and val!=order.get("priceQuote"):
            if order.get("status") in ("قيد التنفيذ","جاهز للتسليم / مكتمل"):raise HTTPException(409,"Approved price is locked")
            try:
                amount=Decimal(val)
                if not amount.is_finite() or amount<0 or amount>1000000 or amount!=amount.quantize(Decimal('.01')):raise ValueError()
            except (InvalidOperation,ValueError):raise HTTPException(422,"Enter a valid SAR amount")
            order["priceApproved"]=False;order["approvedAt"]=None;order["quoteVersion"]=order.get("quoteVersion",0)+1
        order[field]=val
        state.setdefault("auditLogs",[]).insert(0,{"time":datetime.now(timezone.utc).isoformat(),"actor":a["email"],"action":"Order update "+ref+" "+field})
    update_state(mutate)
    return {"ok":True}

@app.post("/api/contact")
async def create_inquiry(request: Request):
    if not ALLOW_TEST_ORDERS:raise HTTPException(503,"Test submissions disabled")
    rate_limit(request, "contact", 20, 60 * 60)
    body = await request.json()
    record = {
        "name": safe_text(str(body.get("name", "")), "الاسم", 120),
        "mobile": normalize_phone(str(body.get("mobile", ""))),
        "msg": safe_text(str(body.get("msg", "")), "الرسالة", 4000),
        "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "status": "جديد",
    }
    def mutate(state):
        state.setdefault("inquiries", []).insert(0, record)
    update_state(mutate)
    return {"ok": True, "inquiry": record}


@app.get("/api/admin/files/{file_id}")
def get_private_file(file_id: str, request: Request):
    a=actor(request)
    if not permits(a,'documents'):raise HTTPException(403,'Permission denied')
    if not re.fullmatch(r"[a-f0-9]{32}", file_id):
        raise HTTPException(status_code=404, detail="الملف غير موجود.")
    state = get_state() or empty_state()
    authorized = any(o.get("attachmentId") == file_id and order_visible(a,o) for o in state.get("orders", []))
    path = UPLOAD_DIR / file_id
    if not authorized or not path.is_file():
        raise HTTPException(status_code=404, detail="الملف غير موجود.")
    order = next(o for o in state.get("orders", []) if o.get("attachmentId") == file_id)
    return FileResponse(path, filename=order.get("attachmentName") or "attachment", media_type="application/octet-stream", content_disposition_type="attachment")



@app.get('/api/admin/team')
def list_team(request:Request):
    a=actor(request)
    if not permits(a,'staff_manage'):raise HTTPException(403,'Permission denied')
    with db() as c:
        rows=[team_public(r) for r in c.execute('SELECT * FROM team ORDER BY email')]
    return {'team':[r for r in rows if a['role']=='owner' or (r['role']=='staff' and set(r['permissions'])<=set(a['permissions']))]}

@app.post('/api/admin/team')
async def save_team(request:Request):
    body=await request.json();email=str(body.get('email','')).strip().lower();role=body.get('role');perms=body.get('permissions');dept=body.get('department');password=body.get('password','');active=body.get('active')
    if not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+',email) or len(email)>254 or email==ADMIN_EMAIL or role not in ('manager','staff') or dept not in DEPTS or not isinstance(active,bool) or not isinstance(password,str) or not isinstance(perms,list) or any(not isinstance(x,str) or x not in PERMS for x in perms):raise HTTPException(422,'Invalid account')
    ps=set(perms)
    if ('staff_manage' in ps and role!='manager') or (ps & {'quote','status','assign','notes','documents'} and not ps & {'orders_all','orders_assigned'}):raise HTTPException(422,'Invalid permissions')
    name=safe_text(str(body.get('name','')),'الاسم',120);phone=normalize_phone(str(body['phone'])) if body.get('phone') else ''
    with db() as c:
        c.execute('BEGIN IMMEDIATE');a=actor(request,c)
        old=c.execute('SELECT * FROM team WHERE email=?',(email,)).fetchone()
        if not permits(a,'staff_manage') or email==a['email'] or (a['role']!='owner' and (role!='staff' or not ps<=set(a['permissions']) or (old and (old['role']!='staff' or not set(json.loads(old['perms']))<=set(a['permissions']))))):raise HTTPException(403,'Permission denied')
        if (not old or password) and not 12<=len(password)<=256:raise HTTPException(422,'Password must contain 12–256 characters')
        pw=password_hash(password) if password else old['password']
        c.execute('INSERT INTO team VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(email) DO UPDATE SET name=excluded.name,password=excluded.password,role=excluded.role,perms=excluded.perms,department=excluded.department,phone=excluded.phone,active=excluded.active,version=excluded.version',(email,name,pw,role,json.dumps(sorted(ps)),dept,phone,int(active),secrets.token_hex(16)))
        c.execute('DELETE FROM team_sessions WHERE email=?',(email,))
        row=c.execute('SELECT body FROM app_state WHERE id=1').fetchone();state=json.loads(row['body']) if row else empty_state();state.setdefault('auditLogs',[]).insert(0,{'time':datetime.now(timezone.utc).isoformat(),'actor':a['email'],'action':'Team account updated '+email});c.execute('INSERT INTO app_state VALUES(1,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body',(json.dumps(state,ensure_ascii=False),))
    return {'ok':True}

# RC2: additive catalog directory and installable preview.
from fastapi.responses import Response, PlainTextResponse
from xml.sax.saxutils import escape as xml_escape

def site_origin(request:Request):
    host=request.url.netloc
    if not re.fullmatch(r"[A-Za-z0-9.-]+(?::[0-9]{1,5})?",host):raise HTTPException(400,"Invalid host")
    return ("https" if IS_PRODUCTION else request.url.scheme)+"://"+host
CATEGORY_DEFAULTS = [
    {"id":"printing","ar":"الطباعة الرقمية","en":"Digital printing"},
    {"id":"student","ar":"الخدمات الطلابية","en":"Student services"},
    {"id":"government","ar":"الخدمات العامة والحكومية","en":"Public and government services"},
    {"id":"justice","ar":"منصة ناجز والخدمات العدلية","en":"Najiz and justice services"},
    {"id":"business","ar":"خدمات الأعمال والسجلات التجارية","en":"Business and commercial registration"},
    {"id":"community","ar":"خدمات المجتمع والأعمال","en":"Community and business services"},
    {"id":"individuals","ar":"خدمات الأفراد والمنشآت","en":"Individual and enterprise services"},
]
with db() as con:
    con.execute("CREATE TABLE IF NOT EXISTS portal_config (id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL)")

def portal_config():
    with db() as con:
        row = con.execute("SELECT body FROM portal_config WHERE id=1").fetchone()
    return json.loads(row["body"]) if row else {"categories": CATEGORY_DEFAULTS, "status_ar":"","status_en":"","hours_ar":"","hours_en":""}

@app.get("/api/portal-config")
def public_portal_config():
    return portal_config()

@app.put("/api/admin/portal-config")
async def save_portal_config(request: Request):
    require_admin(request)
    body = await request.json()
    if not isinstance(body, dict):
        raise HTTPException(422, "Invalid configuration")
    cats = body.get("categories")
    if not isinstance(cats,list) or not 1 <= len(cats) <= 80:
        raise HTTPException(422,"Invalid categories")
    clean=[]
    ids=set()
    for item in cats:
        if not isinstance(item,dict):
            raise HTTPException(422,"Invalid category")
        key=item.get("id","")
        if not isinstance(key,str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,39}",key) or key in ids:
            raise HTTPException(422,"Invalid or duplicate category ID")
        ids.add(key)
        for lang in ("ar","en"):
            if not isinstance(item.get(lang),str):
                raise HTTPException(422,"Both languages required")
        clean.append({"id":key,"ar":safe_text(item["ar"],"Arabic",120),"en":safe_text(item["en"],"English",120)})
    required={x["id"] for x in CATEGORY_DEFAULTS}
    # Keep stable identifiers referenced by the existing order routing and catalog.
    if not required <= ids:
        raise HTTPException(422,"Core categories must remain")
    result={"categories":clean}
    for k in ("status_ar","status_en","hours_ar","hours_en"):
        v=body.get(k,"")
        if not isinstance(v,str) or len(v)>240:
            raise HTTPException(422,"Invalid text")
        result[k]=v.strip()
    with db() as con:
        con.execute("INSERT INTO portal_config VALUES(1,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body",(json.dumps(result,ensure_ascii=False),))
    return result

@app.get("/api/bot-directory")
def bot_directory(request:Request):
    config=portal_config()
    catalog_data=catalog().get("catalog") or {}
    services=catalog_data.get("services",[])
    settings=catalog_data.get("settings",{})
    # Publish only contacts already designated for public departmental enquiries.
    contacts=settings.get("departmentContacts",{})
    support={k:settings[k] for k in ("supportPhone","whatsapp") if settings.get(k)}
    support.update({"hours_ar":config.get("hours_ar",""),"hours_en":config.get("hours_en","")})
    lines=["شركة ركن الوسطى للخدمات والطباعة الرقمية — الرياض","الأسعار تمثل أتعاب الخدمة ولا تشمل الرسوم الحكومية"]
    for c in config["categories"]:
        lines.append(c["ar"]+" / "+c["en"])
        lines.extend("- "+str(s.get("title",""))+" — "+str(s.get("price") or "عرض سعر") for s in services if s.get("category")==c["id"])
    return {"name":"شركة ركن الوسطى للخدمات والطباعة الرقمية","city":"Riyadh","website":site_origin(request),"directoryUrl":site_origin(request)+"/api/bot-directory","categories":config["categories"],"services":services,"contacts":contacts,"customerService":support,"publicTeam":public_features()["specialists"],"text":"\n".join(lines),"liveCheckout":False}

@app.get("/robots.txt")
def robots(request:Request):
    return PlainTextResponse("User-agent: *\nDisallow: /\nSitemap: "+site_origin(request)+"/sitemap.xml\n")

@app.get("/sitemap.xml")
def sitemap(request:Request):
    return Response('<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>'+xml_escape(site_origin(request)+"/")+'</loc></url></urlset>',media_type="application/xml")

@app.get("/manifest.json")
def manifest():
    return JSONResponse({"id":"/","name":"شركة ركن الوسطى للخدمات والطباعة الرقمية","short_name":"ركن الوسطى","lang":"ar","dir":"rtl","start_url":"/","scope":"/","display":"standalone","orientation":"portrait-primary","background_color":"#ffffff","theme_color":"#851f20","icons":[{"src":f"/icons/{n}.png","sizes":f"{n}x{n}","type":"image/png","purpose":"any"} for n in APP_ICON_SIZES]+[{"src":"/icons/512.png","sizes":"512x512","type":"image/png","purpose":"maskable"}]},media_type="application/manifest+json")

@app.get("/portal-icon.svg")
def portal_icon():
    return Response('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><rect width="512" height="512" rx="96" fill="#851f20"/><text x="256" y="330" font-family="Arial,sans-serif" font-size="260" text-anchor="middle" fill="white">ر</text></svg>',media_type="image/svg+xml")

@app.get("/sw.js")
def service_worker():
    # Network-only: never cache private pages, sessions, orders or attachments.
    return Response("self.addEventListener('install',()=>self.skipWaiting());self.addEventListener('activate',e=>e.waitUntil((async()=>{for(const k of await caches.keys())await caches.delete(k);await self.clients.claim()})()));/* network-only v6: no fetch interception */",media_type="application/javascript",headers={"Cache-Control":"no-store"})

@app.get("/admin/categories")
def categories_page(request:Request):
    try:actor(request)
    except HTTPException:return RedirectResponse("/admin",status_code=303)
    return render_portal(admin=True,request=request)

@app.get("/track")
def tracking_page(request:Request):
    return render_portal(request=request)

@app.get("/portal-config.js")
def portal_config_script():
    return Response(PORTAL_CONFIG_JS,media_type="application/javascript",headers={"Cache-Control":"no-store"})

PORTAL_CONFIG_JS = r"""
(async()=>{
const admin=location.pathname.startsWith('/admin');
const el=(tag,text)=>{const n=document.createElement(tag);if(text)n.textContent=text;return n};
let config;try{config=await apiRequest('/api/portal-config')}catch(e){return}
function refreshCategories(){
 const cats=config.categories;
 const tabs=document.getElementById('category-tabs');
 if(tabs){tabs.replaceChildren();for(const c of [{id:'all',ar:'كل الخدمات'},...cats]){const b=el('button',c.ar);b.className='filter-tab'+(activeCategory===c.id?' active':'');b.onclick=()=>setCategoryFilter(c.id,b);tabs.append(b)}}
 const sel=document.getElementById('adm-srv-cat');if(sel){const prior=sel.value;sel.replaceChildren(...cats.map(c=>new Option(c.ar,c.id)));if(cats.some(c=>c.id===prior))sel.value=prior}
}
refreshCategories();
const notice=document.getElementById('catalog-notice');if(notice){const p=el('p','الأسعار تمثل أتعاب الخدمة ولا تشمل الرسوم الحكومية');p.className='notice-banner';notice.after(p)}
if(!admin){
 const status=document.querySelector('.runtime-notice');if(status&&config.status_ar)status.textContent=config.status_ar;
 const contact=document.getElementById('contact-section');if(contact&&config.hours_ar)contact.prepend(el('p','ساعات العمل: '+config.hours_ar));
 if('serviceWorker' in navigator)navigator.serviceWorker.register('/sw.js').catch(()=>{});
 if(location.pathname==='/track')document.getElementById('tracking-section')?.scrollIntoView();
 return;
}
const dash=document.getElementById('admin-dashboard-box');if(!dash)return;
const panel=el('section');panel.className='panel-card';panel.style.margin='16px 0';panel.hidden=true;
const toggle=el('button','إدارة الأقسام وشريط الحالة');toggle.className='btn btn-outline btn-sm';toggle.type='button';toggle.onclick=()=>{panel.hidden=!panel.hidden;if(!panel.hidden)panel.scrollIntoView({block:'nearest'})};dash.prepend(toggle,panel);
function draw(){
 panel.replaceChildren(el('h3','الأقسام وشريط الحالة'));
 const rows=el('div');panel.append(rows);
 const addRow=c=>{const row=el('div');row.className='form-grid-3';for(const k of ['id','ar','en']){const input=el('input');input.className='form-control';input.value=c[k]||'';input.placeholder={id:'category-id',ar:'العربية',en:'English'}[k];input.setAttribute('aria-label',input.placeholder);input.dataset.key=k;if(k==='id'&&c.id)input.readOnly=true;row.append(input)}rows.append(row)};
 config.categories.forEach(addRow);
 const add=el('button','إضافة قسم');add.type='button';add.className='btn btn-outline btn-sm';add.onclick=()=>addRow({});panel.append(add);
 const fields={};for(const [k,label] of Object.entries({status_ar:'شريط الحالة بالعربية',status_en:'Status in English',hours_ar:'ساعات العمل بالعربية',hours_en:'Working hours in English'})){const l=el('label',label);const input=el('input');input.className='form-control';input.value=config[k]||'';l.append(input);panel.append(l);fields[k]=input}
 const save=el('button','حفظ على الخادم');save.type='button';save.className='btn btn-primary';save.onclick=async()=>{try{const payload={categories:[...rows.children].map(row=>Object.fromEntries([...row.querySelectorAll('input')].map(i=>[i.dataset.key,i.value.trim()])))};for(const k in fields)payload[k]=fields[k].value;config=await apiRequest('/api/admin/portal-config',{method:'PUT',body:JSON.stringify(payload)});refreshCategories();draw();showToast('تم الحفظ على الخادم')}catch(e){showToast(e.message)}};panel.append(save);
}
draw();
if(location.pathname==='/admin/categories')panel.hidden=false;
const sync=()=>{const owner=state.adminSession?.role==='owner';toggle.hidden=!owner;if(!owner)panel.hidden=true};sync();new MutationObserver(sync).observe(dash,{attributes:true,attributeFilter:['style']});
})();
"""

# Additive preview extensions. Existing account and order tables remain unchanged.
from html import escape as html_escape
import base64
import binascii

with db() as con:
    con.execute("CREATE TABLE IF NOT EXISTS preview_features (id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL)")
    con.execute("CREATE TABLE IF NOT EXISTS preview_media (id TEXT PRIMARY KEY, kind TEXT NOT NULL, title TEXT NOT NULL, mime TEXT NOT NULL, content BLOB NOT NULL)")
    con.execute("CREATE TABLE IF NOT EXISTS loyalty_wallet (customer_id TEXT PRIMARY KEY REFERENCES customers(id), points INTEGER NOT NULL CHECK(points>=0))")
    con.execute("CREATE TABLE IF NOT EXISTS loyalty_redemptions (customer_id TEXT NOT NULL REFERENCES customers(id), request_key TEXT NOT NULL, ref TEXT NOT NULL UNIQUE, fingerprint TEXT NOT NULL, points INTEGER NOT NULL CHECK(points>0), PRIMARY KEY(customer_id,request_key))")

def feature_config():
    with db() as con:
        row=con.execute("SELECT body FROM preview_features WHERE id=1").fetchone()
    return json.loads(row["body"]) if row else {"packages":[],"discounts":[],"specialists":[],"support":{},"branches":[],"bot_url":""}

def checked_string(v, limit=160):
    if not isinstance(v,str) or len(v)>limit:raise HTTPException(422,"Invalid text")
    return v.strip()

@app.get("/api/features")
def public_features():
    cfg=feature_config()
    with db() as con:
        staff={r["email"]:r for r in con.execute("SELECT email,name,phone FROM team WHERE active=1")}
        images=[dict(r) for r in con.execute("SELECT id,kind,title FROM preview_media")]
    contacts=[]
    for item in cfg["specialists"]:
        r=staff.get(item["email"])
        if r and r["phone"]:
            contacts.append({"name":r["name"],"phone":r["phone"],"categories":item["categories"]})
    return {"packages":cfg["packages"],"specialists":contacts,"support":cfg["support"],"media":images,"bot_url":cfg["bot_url"],"liveCheckout":False}

@app.get("/api/admin/features")
def admin_features(request:Request):
    require_admin(request)
    with db() as con:
        team=[dict(r) for r in con.execute("SELECT email,name FROM team WHERE active=1")]
    return {**feature_config(),"team":team}

@app.put("/api/admin/features")
async def update_features(request:Request):
    require_admin(request)
    b=await request.json()
    if not isinstance(b,dict):raise HTTPException(422,"Invalid configuration")
    result={}
    for key in ("packages","discounts","specialists","branches"):
        rows=b.get(key,[])
        if not isinstance(rows,list) or len(rows)>100 or any(not isinstance(r,dict) for r in rows):raise HTTPException(422,"Invalid rows")
        result[key]=[]
        seen=set()
        for r in rows:
            if key=="packages":
                title=checked_string(r.get("title",""))
                price=checked_string(r.get("price",""),40)
                if not title:raise HTTPException(422,"Package title required")
                result[key].append({"title":title,"price":price,"description":checked_string(r.get("description",""),500)})
            elif key=="discounts":
                code=checked_string(r.get("code",""),32).upper()
                percent=r.get("percent")
                if not re.fullmatch(r"[A-Z0-9-]{1,32}",code) or code in seen or type(percent)!=int or not 1<=percent<=100:raise HTTPException(422,"Invalid discount")
                seen.add(code);result[key].append({"code":code,"percent":percent})
            elif key=="specialists":
                email=checked_string(r.get("email",""),254).lower()
                cats=r.get("categories",[])
                valid={x["id"] for x in portal_config()["categories"]}
                if email in seen or not isinstance(cats,list) or not cats or any(not isinstance(c,str) or c not in valid for c in cats):raise HTTPException(422,"Invalid specialties")
                with db() as con:
                    if not con.execute("SELECT 1 FROM team WHERE email=? AND active=1",(email,)).fetchone():raise HTTPException(422,"Unknown employee")
                seen.add(email);result[key].append({"email":email,"categories":list(dict.fromkeys(cats))})
            else:
                name=checked_string(r.get("name",""));url=checked_string(r.get("url",""),500)
                if not name or not url.startswith("https://"):raise HTTPException(422,"HTTPS branch URL required")
                result[key].append({"name":name,"url":url})
    support=b.get("support",{})
    if not isinstance(support,dict):raise HTTPException(422,"Invalid support")
    phone=checked_string(support.get("phone",""),24)
    result["support"]={"phone":normalize_phone(phone) if phone else "","hours":checked_string(support.get("hours",""))}
    bot=checked_string(b.get("bot_url",""),500)
    if bot and not re.fullmatch(r"https://cdn\.botpress\.cloud/webchat/v[0-9.]+/share\.html\?configUrl=https%3A%2F%2Ffiles\.bpcontent\.cloud%2F[A-Za-z0-9%._-]+",bot):raise HTTPException(422,"Use an approved Botpress hosted webchat link")
    result["bot_url"]=bot
    with db() as con:
        con.execute("INSERT INTO preview_features VALUES(1,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body",(json.dumps(result,ensure_ascii=False),))
    return result

@app.get("/api/customer/loyalty")
def loyalty(request:Request):
    with db() as con:
        customer=customer_actor(request,con)
        if not customer:raise HTTPException(401,"Sign in required")
        row=con.execute("SELECT points FROM loyalty_wallet WHERE customer_id=?",(customer["id"],)).fetchone()
    return {"points":row["points"] if row else 0,"redeemable":ALLOW_TEST_ORDERS}

@app.post("/api/cart/preview-discount")
async def preview_discount(request:Request):
    rate_limit(request,"discount",30,60)
    b=await request.json()
    if not isinstance(b,dict):raise HTTPException(422,"Invalid cart")
    code=checked_string(b.get("code",""),32).upper()
    estimate=cart_estimate(b.get("items"),get_state() or empty_state())
    discount=next((d for d in feature_config()["discounts"] if d["code"]==code),None)
    if not discount:raise HTTPException(404,"Unknown discount")
    total=estimate["total"]
    savings=(Decimal(total)*discount["percent"]/100).quantize(Decimal(".01"),rounding=ROUND_HALF_UP) if total is not None else None
    return {"estimate":estimate,"discount":str(savings) if savings is not None else None,"total":str(Decimal(total)-savings) if savings is not None else None,"binding":False,"liveCheckout":False}

@app.post("/api/admin/media")
async def upload_preview_media(request:Request):
    require_admin(request)
    b=await request.json()
    if not isinstance(b,dict):raise HTTPException(422,"Invalid image")
    kind=b.get("kind")
    if kind not in ("banner","service","gallery"):raise HTTPException(422,"Invalid image category")
    title=checked_string(b.get("title",""))
    encoded=b.get("data","")
    if not isinstance(encoded,str) or len(encoded)>1800000:raise HTTPException(413,"Image too large")
    try:raw=base64.b64decode(encoded,validate=True)
    except (ValueError,binascii.Error):raise HTTPException(422,"Invalid image")
    # Decode and re-encode server-side; reject malformed images and decompression bombs.
    from PIL import Image, UnidentifiedImageError
    try:
        with Image.open(io.BytesIO(raw)) as img:
            if img.width*img.height>12000000 or img.format not in ("JPEG","PNG","WEBP"):raise ValueError()
            img.thumbnail((1600,1600))
            out=io.BytesIO();img.convert("RGB").save(out,format="JPEG",quality=82)
            content=out.getvalue()
    except (ValueError,OSError,Image.DecompressionBombError):raise HTTPException(422,"Invalid image")
    key=uuid4().hex
    with db() as con:
        con.execute("BEGIN IMMEDIATE")
        if con.execute("SELECT COUNT(*) FROM preview_media").fetchone()[0]>=100:raise HTTPException(409,"Image limit reached")
        con.execute("INSERT INTO preview_media VALUES(?,?,?,?,?)",(key,kind,title,"image/jpeg",content))
    return {"id":key}

@app.get("/media/{key}")
def read_preview_media(key:str):
    with db() as con:row=con.execute("SELECT mime,content FROM preview_media WHERE id=?",(key,)).fetchone()
    if not row:raise HTTPException(404,"Image not found")
    return Response(row["content"],media_type=row["mime"],headers={"Cache-Control":"public, max-age=3600"})

@app.delete("/api/admin/media/{key}")
def delete_preview_media(key:str,request:Request):
    require_admin(request)
    with db() as con:con.execute("DELETE FROM preview_media WHERE id=?",(key,))
    return {"ok":True}

def receipt_html(order):
    fields=[("رقم الطلب","ref"),("الخدمة","servicesSummary"),("الحالة","status"),("عرض السعر (ريال)","priceQuote"),("تاريخ الطلب","createdAt")]
    rows="".join("<p><strong>"+label+"</strong> : "+html_escape(str(order.get(key) or ""))+"</p>" for label,key in fields)
    return HTMLResponse('<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>بيان طلب تجريبي</title><body style="font-family:Arial;padding:24px;color:#111827"><h1>شركة ركن الوسطى</h1><h2>بيان طلب تجريبي — ليس فاتورة ضريبية</h2>'+rows+'<button onclick="window.print()">طباعة / حفظ PDF</button></body></html>',headers={"Cache-Control":"no-store"})

@app.get("/admin/receipt/{ref}")
def admin_receipt(ref:str,request:Request):
    a=actor(request)
    order=next((o for o in (get_state() or empty_state())["orders"] if o.get("ref")==ref and order_visible(a,o)),None)
    if not order:raise HTTPException(404,"Order not found")
    return receipt_html(order)

@app.post("/api/track/receipt")
async def tracked_receipt(request:Request):
    rate_limit(request,"track-receipt",30,900)
    b=await request.json()
    if not isinstance(b,dict):raise HTTPException(422,"Invalid request")
    order=find_order(get_state() or empty_state(),checked_string(b.get("ref",""),64),normalize_phone(checked_string(b.get("mobile",""),24)))
    if not order:raise HTTPException(404,"Order not found")
    return receipt_html(order)

@app.get("/api/admin/branch-qr/{index}")
def branch_qr(index:int,request:Request):
    require_admin(request)
    branches=[{"name":"Website","url":site_origin(request)}]+feature_config()["branches"]
    if not 0<=index<len(branches):raise HTTPException(404,"Unknown branch")
    import qrcode
    out=io.BytesIO()
    qrcode.make(branches[index]["url"]).save(out,format="PNG")
    return Response(out.getvalue(),media_type="image/png",headers={"Cache-Control":"no-store"})

@app.get("/preview-features.js")
def preview_features_script():
    return Response(PREVIEW_FEATURES_JS,media_type="application/javascript",headers={"Cache-Control":"no-store"})

PREVIEW_FEATURES_JS = r"""

(async()=>{
const admin=location.pathname.startsWith('/admin');
const $=id=>document.getElementById(id);
const el=(tag,text)=>{const x=document.createElement(tag);if(text)x.textContent=text;return x};
const btn=(label,fn)=>{const b=el('button',label);b.type='button';b.className='btn btn-outline btn-sm';b.onclick=async()=>{try{await fn()}catch(e){showToast(e.message)}};return b};
const panel=(title)=>{const p=el('section');p.className='panel-card';p.style.margin='16px 0';p.append(el('h3',title));return p};
const input=(label,value='')=>{const l=el('label',label),i=el('input');i.className='form-control';i.value=value;l.append(i);return [l,i]};
const wa=phone=>'whatsapp://send?phone=966'+phone.slice(1)+'&text='+encodeURIComponent('مرحباً، أود الاستفسار عن خدمات ركن الوسطى');
const f=await apiRequest('/api/features');
const cfg=await apiRequest('/api/portal-config');
if(!admin){
 const root=$('services-section');
 if(f.packages.length){const p=panel('باقات التوفير والاشتراكات');for(const item of f.packages){const card=panel(item.title);card.append(el('p',item.description),el('strong',item.price));p.append(card)}root.append(p)}
 if(f.specialists.length||f.support.phone||f.support.hours){const p=panel('خدمات ركن الوسطى');for(const s of f.specialists){const card=panel(s.name);for(const id of s.categories){const badge=el('span',cfg.categories.find(c=>c.id===id)?.ar||id);badge.className='cat-badge';badge.style.margin='4px';card.append(badge)}const a=el('a','واتساب '+s.phone);a.href=wa(s.phone);a.className='btn btn-whatsapp btn-sm';card.append(el('p'),a);p.append(card)}if(f.support.phone||f.support.hours){const card=panel('خدمة العملاء');card.append(el('p','الاستفسارات والمتابعة والشكاوى'),el('p',f.support.hours));if(f.support.phone){const a=el('a',f.support.phone);a.href=wa(f.support.phone);card.append(a)}p.append(card)}root.append(p)}
 for(const kind of ['banner','service','gallery']){const images=f.media.filter(m=>m.kind===kind);if(!images.length)continue;const p=panel({banner:'الإعلانات',service:'صور الخدمات',gallery:'معرض أعمالنا'}[kind]);for(const m of images){const img=el('img');img.src='/media/'+m.id;img.alt=m.title;img.loading='lazy';img.style.cssText='max-width:100%;width:280px;border-radius:12px;margin:8px';img.onerror=()=>img.remove();p.append(img)}root.append(p)}
 const [l,code]=input('كود الخصم');const cart=$('cart-items-list');const result=el('p');const w=el('p');cart.after(l,btn('حساب الخصم التجريبي',async()=>{const r=await apiRequest('/api/cart/preview-discount',{method:'POST',body:JSON.stringify({code:code.value,items:state.cart.map(x=>x.pricing)})});result.textContent=r.total===null?'السعر بعد المراجعة':'الإجمالي التقديري بعد الخصم: '+r.total+' ر.س (غير ملزم)'}),result,w);
 try{const v=await apiRequest('/api/customer/loyalty');w.textContent='رصيد النقاط: '+v.points+' — خصم تجريبي فقط';const [pl,pi]=input('النقاط المراد استخدامها','0');pi.type='number';pi.min='0';pi.max=String(v.points);pi.step='1';pi.oninput=()=>{window.ruknLoyaltyPoints=0};w.after(pl,btn('حساب خصم النقاط',async()=>{const r=await apiRequest('/api/cart/loyalty-estimate',{method:'POST',body:JSON.stringify({points:Number(pi.value),items:state.cart.map(x=>x.pricing)})});window.ruknLoyaltyPoints=r.points;result.textContent=r.total===null?'السعر بعد المراجعة':'بعد خصم النقاط: '+r.total+' ر.س (تقديري)'}))}catch(_){w.textContent='نقاط الولاء: سجّل الدخول لعرض الرصيد'}
 const track=$('tracking-result-box');track.after(btn('عرض بيان الطلب / طباعة',async()=>{const r=await fetch('/api/track/receipt',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({ref:$('track-ref-input').value,mobile:$('track-mobile-input').value})});if(!r.ok)throw Error('تعذر العثور على الطلب');const url=URL.createObjectURL(new Blob([await r.text()],{type:'text/html'}));const a=el('a','فتح بيان الطلب');a.href=url;a.target='_blank';a.rel='noopener';track.after(a)}));
 if(f.bot_url){const a=el('a','محادثة الدعم');a.href=f.bot_url;a.target='_blank';a.rel='noopener noreferrer';a.className='btn btn-primary rukn-chat-launcher';a.setAttribute('aria-label','محادثة الدعم');document.body.append(a)}
 return;
}
const dash=$('admin-dashboard-box');const box=panel('الباقات والتسويق والصور والتخصصات');box.hidden=true;dash.append(box);
let loaded=false;
async function load(){const c=await apiRequest('/api/admin/features');box.replaceChildren(el('h3','إدارة المزايا التجريبية'));const fields={};
for(const [k,label] of Object.entries({packages:'الباقات: title / price / description',discounts:'الخصومات: code / percent',branches:'الفروع: name / url'})){const l=el('label',label),t=el('textarea');t.className='form-control';t.rows=4;t.value=JSON.stringify(c[k],null,2);l.append(t);box.append(l);fields[k]=t}
const specialists=el('div');specialists.append(el('h4','التخصصات العامة المنشورة للموظفين'));const selects=[];for(const member of c.team){const l=el('label',member.name),s=el('select');s.multiple=true;s.className='form-control';for(const cat of cfg.categories){const o=new Option(cat.ar,cat.id);o.selected=c.specialists.find(x=>x.email===member.email)?.categories.includes(cat.id)||false;s.add(o)}l.append(s);specialists.append(l);selects.push([member.email,s])}box.append(specialists);
const [pl,phone]=input('رقم خدمة العملاء للنشر',c.support.phone||'');const [hl,hours]=input('ساعات العمل',c.support.hours||'');const [bl,bot]=input('رابط Botpress Webchat المستضاف',c.bot_url);box.append(pl,hl,bl,btn('حفظ الإعدادات',async()=>{const payload={};for(const k in fields)payload[k]=JSON.parse(fields[k].value);payload.specialists=selects.map(([email,s])=>({email,categories:[...s.selectedOptions].map(o=>o.value)})).filter(x=>x.categories.length);payload.support={phone:phone.value,hours:hours.value};payload.bot_url=bot.value;await apiRequest('/api/admin/features',{method:'PUT',body:JSON.stringify(payload)});showToast('تم الحفظ');await load()}));
const media=panel('إدارة الصور والمعرض');const kind=el('select');for(const [v,t] of [['banner','بنر'],['service','خدمة'],['gallery','معرض']])kind.add(new Option(t,v));const [tl,title]=input('عنوان الصورة');const file=el('input');file.type='file';file.accept='image/jpeg,image/png,image/webp';media.append(kind,tl,file,btn('رفع الصورة',async()=>{const image=file.files[0];if(!image||image.size>1300000)throw Error('اختر صورة حتى 1.3 MB');const data=await new Promise((resolve,reject)=>{const reader=new FileReader();reader.onload=()=>resolve(reader.result.split(',')[1]);reader.onerror=reject;reader.readAsDataURL(image)});await apiRequest('/api/admin/media',{method:'POST',body:JSON.stringify({kind:kind.value,title:title.value,data})});await load()}));for(const m of (await apiRequest('/api/features')).media){const row=el('p',m.title||m.kind);row.append(btn('حذف',async()=>{if(confirm('حذف الصورة؟')){await apiRequest('/api/admin/media/'+m.id,{method:'DELETE'});await load()}}));media.append(row)}box.append(media);
const qr=panel('باركود الموقع والفروع');for(const [i,r] of [{name:'الموقع'},...c.branches].entries()){const a=el('a',r.name+' — فتح QR للطباعة');a.href='/api/admin/branch-qr/'+i;a.target='_blank';qr.append(el('p'),a)}box.append(qr);
const receipt=panel('بيان الطلب التجريبي');const [rl,ref]=input('الرقم المرجعي');receipt.append(rl,btn('عرض البيان',()=>window.open('/admin/receipt/'+encodeURIComponent(ref.value),'_blank','noopener')));box.append(receipt);
}
const toggle=btn('الباقات والتسويق والمعرض',async()=>{box.hidden=!box.hidden;if(!box.hidden){await load();box.scrollIntoView({block:'start'})}});dash.prepend(toggle);const sync=()=>{toggle.hidden=state.adminSession?.role!=='owner';if(toggle.hidden)box.hidden=true};sync();new MutationObserver(sync).observe(dash,{attributes:true,attributeFilter:['style']});
})().catch(e=>console.error('Preview extensions',e));

"""

@app.get("/print-tools.js")
def print_tools_script():
    return Response(PRINT_TOOLS_JS,media_type="application/javascript",headers={"Cache-Control":"no-store"})

PRINT_TOOLS_JS = r"""

(()=>{
if(location.pathname.startsWith('/admin'))return;
const $=id=>document.getElementById(id);
const el=(tag,text)=>{const n=document.createElement(tag);if(text)n.textContent=text;return n};
const button=(text,fn)=>{const b=el('button',text);b.type='button';b.className='btn btn-outline btn-sm';b.onclick=()=>Promise.resolve().then(fn).catch(e=>showToast(e.message));return b};
const langKey='rukn-language';
let en=localStorage.getItem(langKey)==='en';
const pairs={'الرئيسية':'Home','الخدمات':'Services','خدماتنا':'Our services','حاسبة الطباعة':'Print calculator','آلية العمل':'How it works','متابعة الطلب / طلباتي':'Track orders / My orders','متابعة الطلب':'Track order','تواصل وشكاوى':'Contact and complaints','السلة':'Cart','كل الخدمات':'All services','الطباعة الرقمية':'Digital printing','الخدمات الطلابية':'Student services','الخدمات العامة والحكومية':'Public and government services','اطلب خدمتك الآن':'Request a service','استعرض الخدمات':'Browse services','تواصل مباشر واتساب':'Contact via WhatsApp','الخصوصية':'Privacy','الشروط':'Terms','إغلاق':'Close','تفريغ السلة':'Empty cart','إتمام إرسال الطلب':'Submit order','عرض سعر':'Request a quote','معاينة حية للطباعة':'Live print preview','السابق':'Previous','التالي':'Next','محول الصور وملفات PDF':'Image and PDF converter','إرسال الملف للطباعة الآن':'Send file to printing','تحويل الصور ودمج PDF':'Convert images and merge PDFs','تحويل PDF إلى صور':'Convert PDF to images','تنزيل الناتج':'Save output','أبيض وأسود':'Black and white','ملون':'Colour','وجه واحد':'Single-sided','وجهين':'Double-sided','بدون تغليف':'No binding','تغليف حراري':'Thermal binding','تدبيس':'Stapling','تخريم':'Hole punching','كود الخصم':'Discount code','حساب الخصم التجريبي':'Preview discount','باقات التوفير والاشتراكات':'Packages and subscriptions','خدمات ركن الوسطى':'Our team','خدمة العملاء':'Customer service','معرض أعمالنا':'Gallery','الإعلانات':'Announcements','صور الخدمات':'Service images','الأسعار تمثل أتعاب الخدمة ولا تشمل الرسوم الحكومية':'Service fees exclude government charges','شركة ركن الوسطى للخدمات والطباعة الرقمية':'Rukn Alwasata Services & Digital Printing','ركن الوسطى للخدمات والطباعة الرقمية':'Rukn Alwasata Services & Digital Printing','خدماتك في مكان واحد':'All your services in one place','وجهتك المتكاملة للطباعة والخدمات الطلابية والعامة':'Your destination for printing, student and public services'};
Object.assign(pairs,{"ركن الوسطى للخدمات | اطلب وتابع خدمتك — نسهّل عليك إنجاز طلبك":"Request and track your services with ease","أرسل طلبك من خلال الموقع. لا ترسل كلمات مرور أو رموز تحقق. تظهر رسالة نجاح بعد حفظ الطلب على الخادم.":"Submit requests through this website. Never send passwords or verification codes. A confirmation appears after the server saves your request.","أرسل طلبك من الموقع، وسجّل بياناته للمتابعة. نراجع التفاصيل ونتواصل معك قبل بدء التنفيذ، مع إمكانية حساب الطباعة وحفظ الخدمات في السلة ومتابعة حالة الطلب برقم مرجعي واضح.":"Submit and track your request online. We review the details and contact you before starting work. Estimate printing costs, save services in your cart and track your request using its reference number.","تسجيل الطلبات":"Submit requests","إرسال الطلب مع رقم مرجعي فوري وإمكانية إرفاق الملفات.":"Submit a request with attachments and receive a reference number.","متابعة حالة الطلب":"Order tracking","تحقق من الحالة وملاحظات الإدارة والموافقة على السعر.":"Check progress, staff notes and price approval.","تواصل واضح":"Clear communication","مراجعة التفاصيل قبل التنفيذ وعدم تحصيل مبلغ قبل الاعتماد.":"We review details before starting work and do not collect payment before approval.","خدمة مرتبة من البداية":"A clear process from the start","تحديد الخدمة المطلوبة":"Choose a service","اختر من الطباعة الرقمية أو الخدمات الطلابية أو المنصات الإلكترونية.":"Choose printing, student services or online platform assistance.","إضافة بيانات التواصل":"Add contact details","أدخل الاسم ورقم الجوال ووصف الطلب دون أي بيانات سرية.":"Enter your name, mobile number and request description without confidential information.","حفظ الطلب للمتابعة":"Save your request for tracking","احتفظ بالرقم المرجعي لمتابعة التنفيذ وتأكيد السعر.":"Keep your reference number to track progress and confirm the price.","ابدأ طلبك":"Start your request","اختر الخدمة التي تحتاجها":"Choose the service you need","أرسل تفاصيلك عبر النموذج، وسيتم حفظ الطلب لتتمكن الإدارة من مراجعته ومتابعته.":"Submit your details using the form so our team can review and track your request.","الأسعار والمدد قابلة للتحديث من الإدارة. يظهر عرض السعر عندما لا يكون السعر محددًا.":"Prices and turnaround times may change. A quote is required when no fixed price is available.","الخدمات العامة والحكومية (33 منصة)":"Public and government services (33 platforms)","جميع المحاور (7 محاور / 33 منصة)":"All topics (7 topics / 33 platforms)","1. البوابة والدخول الموحد والبيانات":"1. Portals, single sign-on and data","2. خدمات الداخلية والأحوال الشخصية والمرور":"2. Interior, civil affairs and traffic","3. الخدمات العدلية والقضائية والتوثيق":"3. Justice and notarisation","4. سوق العمل والتأمينات والمهارات":"4. Labour, insurance and skills","5. الدعم والحماية الاجتماعية والإسكان":"5. Social support and housing","6. قطاع الأعمال والتجارة والزكاة والجمارك":"6. Business, commerce, tax and customs","7. الصحة والتعليم والخدمات العامة":"7. Health, education and public services","عرض السلة":"View cart","الانتقال لنموذج الطلب":"Go to request form","حاسبة الطباعة الذكية":"Smart print calculator","احسب طلب الطباعة الرقمية مسبقاً":"Estimate your digital printing cost","تعتمد على جدول الأسعار المحدّث من الإدارة، وتنقل المواصفات كاملة إلى السلة بضغطة واحدة.":"Uses the current price list and transfers your specifications to the cart in one click.","المقاس":"Paper size","نوع الطباعة (اللون)":"Colour mode","الوجه":"Sides","عدد الصفحات (حد أدنى 1)":"Pages (minimum 1)","عدد النسخ (حد أدنى 1)":"Copies (minimum 1)","التغليف والإنهاء":"Binding and finishing","بدون":"None","سلك / حلزوني":"Spiral binding","طريقة احتساب التغليف والإنهاء:":"Finishing charge method:","لكل نسخة":"Per copy","للطلب كامل (مرة واحدة)":"Per order (once)","للطلب كامل":"Per order","السعر التقديري الفوري":"Instant estimate","المدة المتوقعة: من 15 دقيقة إلى ساعتين، بحسب حجم الطلب":"Estimated turnaround: 15 minutes to 2 hours, depending on order size","إعادة ضبط":"Reset","أضف تفاصيل الطباعة إلى السلة":"Add print specifications to cart","بخطوات بسيطة":"Simple steps","من الطلب إلى الإنجاز":"From request to completion","أرسل طلبك":"Submit your request","اختر الخدمة واكتب التفاصيل وبيانات التواصل وأرفق ملفك إن وُجد.":"Choose a service, enter the details and attach a file if needed.","نتواصل معك":"We contact you","نراجع الطلب ونتواصل معك لتأكيد التفاصيل والتكلفة قبل بدء التنفيذ.":"We review your request and confirm details and price before starting.","تابع التنفيذ":"Track progress","يُسجَّل طلبك برقم مرجعي ويمكن لفريق العمل تحديث حالته وملاحظاته.":"Your request receives a reference number and our team can update its status and notes.","نموذج الطلب":"Request form","ما الخدمة التي تحتاجها؟":"Which service do you need?","أدخل معلومات التواصل ووصفًا مختصرًا. سنحفظ الطلب في النظام ونرسل لك رقمًا لمتابعته.":"Enter contact information and a short description to receive a tracking reference.","تنبيه أمني: لا تُرسل كلمات المرور أو رموز التحقق أو بيانات الدخول الحكومية أو البنكية. نحتاج فقط معلومات التواصل وتفاصيل الخدمة.":"Security notice: never submit passwords, verification codes or government or bank login details. Only contact and service details are needed.","اترك هذا الحقل فارغًا":"Leave this field empty","الاسم الكامل *":"Full name *","رقم الجوال *":"Mobile number *","الخدمة المطلوبة (بالإضافة إلى عناصر السلة إن وُجدت)":"Requested service (in addition to cart items)","— اختر خدمة أو اعتمد عناصر السلة فقط —":"— Select a service or use cart items only —","تفاصيل الطلب *":"Request details *","إرفاق ملف (اختياري — PDF, DOCX, PNG, JPG حتى 20MB)":"Attach file (optional — PDF, DOCX, PNG, JPG up to 20 MB)","القسم المختص":"Department","الخدمات الحكومية (إرشاد)":"Government services (guidance)","القرطاسية والأعمال الفنية":"Stationery and artwork","طريقة الدفع المفضلة (لا تحصيل الآن)":"Preferred payment method (no collection now)","عرض سعر أولاً":"Quote first","عند الاستلام":"On collection","تحويل بنكي":"Bank transfer","مدى":"mada","في حال تعذر رفع ملف كبير أو واجهتك صعوبة، يمكنك إرسال التفاصيل عبر واتساب المباشر.":"If a large upload fails, you may contact us via WhatsApp.","قرأت":"I have read the","سياسة الخصوصية":"Privacy policy","وأفهم أن بياناتي ستُستخدم لمعالجة الطلب والتواصل بشأنه، وأنه لا يتم تحصيل مبلغ قبل مراجعة الطلب واعتماد السعر.":"and understand that my data is used to process my request and contact me, with no payment before review and price approval.","إرسال الطلب":"Submit request","الطلبات غير متاحة أثناء الاختبار":"Requests are disabled during preview","جارٍ إرسال الطلب...":"Submitting request...","إرسال التفاصيل عبر واتساب":"Send details via WhatsApp","تم تسجيل طلبك بنجاح":"Request saved successfully","رقمك المرجعي:":"Reference number:","نسخ الرقم المرجعي":"Copy reference","طباعة / حفظ الإيصال":"Print / save receipt","متابعة الطلب الآن":"Track request now","تحقق من حالة طلبك":"Check your request status","أدخل الرقم المرجعي ورقم الجوال اللذين استخدمتهما عند إرسال الطلب.":"Enter the reference and mobile number used to submit your request.","الرقم المرجعي":"Reference number","رقم الجوال":"Mobile number","بحث ومتابعة":"Search and track","إجابات سريعة":"Quick answers","الأسئلة الشائعة":"Frequently asked questions","كيف أرسل طلب الخدمة؟":"How do I submit a request?","اختر الخدمة أو أضفها إلى السلة، واكتب بيانات التواصل ووصفًا مختصرًا، ثم أرسل النموذج. سيظهر لك رقم مرجعي بعد التسجيل.":"Choose a service or add it to the cart, enter your contact details and description, and submit the form for a reference number.","هل إرسال النموذج يعني بدء تنفيذ الخدمة أو تحصيل مبلغ مالي؟":"Does submitting the form start work or trigger a payment?","لا. النموذج طلب تسجيل ومراجعة وتنسيق. يتم توضيح نطاق الخدمة والسعر ومدة التنفيذ ولا يتم تحصيل أي مبلغ قبل مراجعة الطلب واعتماد السعر.":"No. It is a request for review and coordination. Scope, price and timing are confirmed before payment.","كيف أتابع طلبي؟":"How can I track my request?","افتح قسم «متابعة الطلب / طلباتي» وأدخل الرقم المرجعي ورقم الجوال اللذين استخدمتهما عند الإرسال لاستعراض الخط الزمني للحالة وملاحظات الإدارة والموافقة على السعر.":"Open Track orders and enter your reference and mobile number to see progress, notes and price approval.","هل أرسل كلمة المرور أو بيانات حسابي؟":"Should I send my password or account details?","لا. لا ترسل كلمات مرور أو رموز تحقق أو بيانات دخول حكومية أو مصرفية. النموذج لا يحتاجها ولا يطلبها مطلقًا.":"No. Never send passwords, verification codes or government or banking credentials. The form does not require them.","هل لديك استفسار أو ملاحظة أو شكوى؟":"Have a question, suggestion or complaint?","تواصل معنا مباشرة عبر النموذج أو عبر الواتساب المعتمد.":"Contact us using the form or our official WhatsApp contact.","الاسم *":"Name *","الرسالة / الاستفسار / الشكوى *":"Message / enquiry / complaint *","إرسال الرسالة":"Send message","تواصل عبر واتساب":"Contact via WhatsApp","سلة الطلبات":"Request cart","لا يتم تحصيل أي مبلغ قبل مراجعة الطلب واعتماد السعر النهائي معك.":"No payment is collected before reviewing your request and approving the final price.","خدمة أخرى":"Other service","احسب طلب الطباعة":"Calculate printing cost","أضف إلى السلة":"Add to cart","ما يُفضّل تجهيزه قبل الطلب:":"What to prepare:","حسب الحاسبة":"See calculator","من 24 إلى 48 ساعة":"24–48 hours","من 15 دقيقة إلى ساعتين، بحسب حجم الطلب":"15 minutes to 2 hours, depending on order size","لا توجد خدمات مطابقة لمعايير البحث أو التصفية الحالية.":"No services match the current search or filters.","عرض بيان الطلب / طباعة":"View / print request statement","فتح بيان الطلب":"Open request statement","محادثة الدعم":"Support chat","النقاط المراد استخدامها":"Points to use","حساب خصم النقاط":"Calculate points discount","نقاط الولاء: سجّل الدخول لعرض الرصيد":"Loyalty points: sign in to view your balance","الاستفسارات والمتابعة والشكاوى":"Enquiries, tracking and complaints","تنفيذ التحويل / Convert":"Convert","حساب العميل / Account":"Customer account","التنقل الرئيسي":"Main navigation","شريط التنقل السريع للجوال":"Mobile quick navigation","مثال: عبدالله محمد":"e.g. Alex Smith","اكتب وصفًا واضحًا للخدمة أو الملاحظات المطلوبة...":"Describe the requested service or notes...","مثال: RW-20261129-A1B2C3D4":"e.g. RW-20261129-A1B2C3D4","ابحث باسم الخدمة أو المنصة (مثال: أبشر، قوى، ناجز، طباعة، بحث)...":"Search services or platforms (e.g. Absher, Qiwa, Najiz, printing)...","منصة ناجز والخدمات العدلية":"Najiz and justice services","خدمات الأعمال والسجلات التجارية":"Business and commercial registration","خدمات المجتمع والأعمال":"Community and business services","خدمات الأفراد والمنشآت":"Individual and enterprise services","الشروط والأحكام":"Terms and conditions","تلتزم":"commits to","بحماية خصوصية بيانات التواصل وتفاصيل الطلبات وعدم استخدامها لغير معالجة طلبك والتواصل معك بشأنه.":"protecting your contact and request data and using it only to process your request and contact you.","يُمنع تماماً إرسال كلمات المرور أو رموز التحقق أو بيانات الدخول الحكومية أو البنكية عبر المنصة.":"Never send passwords, verification codes, government or banking credentials through this platform.","1. إرسال الطلب عبر المنصة يُعد طلب مراجعة وتنسيق ولا يعني بدء التنفيذ الفعلي أو تحصيل أي مبلغ قبل مراجعة الطلب واعتماد السعر.":"1. Submitting a request is for review and coordination only; work and payment do not begin before review and price approval.","2. إخلاء مسؤولية للخدمات الإلكترونية والحكومية: يقتصر دور المنصة على الإرشاد والمساندة وتنظيم الطلبات وفق المتطلبات النظامية المعلنة، وتخضع القرارات والأهليات لأنظمة الجهات المختصة.":"2. Government and online services: we provide guidance and assistance only. Decisions and eligibility are governed by the relevant authorities.","3. التعديل والإلغاء: يمكن تعديل أو إلغاء الطلب مجاناً قبل بدء التنفيذ الفعلي، أما بعد بدء التنفيذ فتُحتسب الأعمال أو المواد المنفّذة بالاتفاق.":"3. Changes and cancellation: requests may be changed or cancelled free before work starts. Work and materials already used may be charged by agreement.","النفاذ الوطني الموحد (نفاذ)":"National Single Sign-On (Nafath)","مساندة وإرشاد في خدمات التحقق من الهوية الرقمية وتوثيق المعاملات والربط مع المنصات الحكومية والبنكية المعتمدة.":"Guidance on digital identity verification, transaction authentication and approved government and banking platforms.","تجهيز الهوية أو رقم الجوال المرتبط دون إرسال كلمات مرور أو رموز تحقق.":"Prepare your ID or linked mobile number; never share passwords or verification codes.","المنصة الوطنية الموحدة (GOV.SA)":"Unified National Platform (GOV.SA)","الاستدلال والبحث في الدليل المركزي الشامل للخدمات الحكومية والأنظمة والسياسات والمعلومات.":"Help finding official services, policies, regulations and information.","تحديد اسم الجهة أو موضوع الخدمة المطلوب الاستعلام عنها.":"Specify the agency or service you need.","تطبيق توكلنا":"Tawakkalna","إرشاد ومساعدة في استعراض المحفظة الرقمية للوثائق والهويات والتصاريح والبيانات الصحية والتعليمية والمرورية.":"Guidance on the digital wallet for documents, IDs, permits and health, education and traffic information.","تحديد الخدمة المطلوبة بدقة دون مشاركة أي بيانات دخول سرية.":"Specify the service without sharing credentials.","منصة بياناتي":"Bayanati","مساندة في استعراض وإدارة ومشاركة البيانات الشخصية والوثائق الرسمية الموثقة رقمياً.":"Help viewing, managing and sharing authenticated digital personal records.","توضيح نوع الوثيقة أو البيان المطلوب معالجته.":"Specify the document or record.","منصة أبشر أفراد":"Absher Individuals","إرشاد ومساندة في خدمات الهوية الوطنية، سجل الأسرة، المواليد والوفيات، الجوازات، الإقامات، التأشيرات، الرخص، والمخالفات المرورية.":"Guidance on national ID, family records, births, deaths, passports, residency, visas, licences and traffic violations.","تحديد نوع المعاملة وتجهيز المستندات أو البيانات المطلوبة للمراجعة.":"Specify the transaction and relevant supporting documents.","منصة أبشر أعمال":"Absher Business","مساندة في إدارة المنشآت والمفوضين، إصدار وتجديد الإقامات للعمالة، التأشيرات، نقل الخدمات، وتحديث بيانات المركبات والمنشأة.":"Assistance with establishments, authorised representatives, residency renewals, visas, employee transfers and business or vehicle records.","تجهيز بيانات المنشأة ورقم السجل أو الإقامة المطلوب إجراء الخدمة لها.":"Prepare establishment or residency details.","منصة أبشر سفر":"Absher Travel","تسهيل إجراءات المسافرين والمنافذ والبيانات المرتبطة بالسفر والعبور.":"Guidance on travellers, border crossings and travel-related data.","توضيح موعد السفر والبيانات العامة المتعلقة بالإجراء.":"Provide travel date and general transaction details.","منصة ناجز":"Najiz","إرشاد في خدمات الوكالات الإلكترونية (إصدار، فسخ، استعلام)، المحاكم والدعاوى، الجلسات عن بُعد، التنفيذ، العقارات، والعقود.":"Guidance on electronic powers of attorney, court cases, remote hearings, enforcement, property and contracts.","تجهيز ملخص الطلب وأرقام الأطراف أو الصكوك ذات العلاقة.":"Prepare a request summary and relevant party or deed references.","منصة نافذ":"Nafith","مساندة في تنظيم وإدارة السندات التنفيذية الإلكترونية (مثل السند لأمر) والعقود المرتبطة بها.":"Assistance with electronic enforceable instruments, promissory notes and related contracts.","تجهيز بيانات السند أو العقد وشروطه الأساسية للمراجعة.":"Prepare instrument or contract details and basic terms.","التوثيق / الموثقون المعتمدون":"Notarisation / authorised notaries","إرشاد وتنسيق لتوثيق الوكالات والعقود والإقرارات والتصرفات النظامية عبر الجهات المعتمدة.":"Guidance on authenticating powers of attorney, contracts, declarations and legal transactions through authorised entities.","تجهيز الهويات والبيانات النظامية المطلوبة للتوثيق.":"Prepare the IDs and legally required details.","منصة قوى":"Qiwa","مساندة في عقود العمل، نقل الخدمات، رخص العمل، التوطين ونطاقات المنشآت، اللوائح التنظيمية، وحاسبات نظام العمل.":"Assistance with employment contracts, transfers, work permits, localisation, Nitaqat, labour regulations and calculators.","تجهيز بيانات المنشأة أو العامل وتفاصيل الطلب.":"Prepare establishment or employee information.","منصة مساند":"Musaned","مساندة في استقدام العمالة المنزلية وذوي الإعاقة، استعراض المكاتب والشركات المعتمدة، وتوثيق العقود ونقل الخدمات.":"Guidance on domestic worker recruitment, authorised agencies, contract documentation and transfers.","تحديد نوع العمالة والمواصفات أو رقم العقد المطلوب متابعته.":"Specify recruitment requirements or contract reference.","التأمينات الاجتماعية (تأميناتي)":"Social Insurance (GOSI)","إرشاد في تسجيل المشتركين، المدد والأجور، شهادات الاشتراك والتعريف بالمعاش، التقاعد، ساند، والإصابات المهنية.":"Guidance on registrations, contribution periods, wages, certificates, retirement, SANED and occupational injuries.","تحديد نوع الشهادة أو الخدمة التأمينية المطلوبة.":"Specify the certificate or insurance service.","منصة مدد":"Mudad","مساندة في حماية الأجور، رفع مسيرات الرواتب، وإدارة الرواتب للمنشآت.":"Assistance with wage protection, payroll submissions and business payroll management.","تجهيز ملفات الرواتب أو بيانات المنشأة وفق المتطلبات.":"Prepare payroll or establishment records.","منصة بحر":"Bahr","مساندة في تنظيم عقود العمل المرن والعمل عن بُعد والفرص المرتبطة بهما.":"Assistance with flexible and remote work contracts and related opportunities.","توضيح طبيعة التعاقد والبيانات الأساسية المطلوبة.":"Specify contract type and basic requirements.","منصة جدارات":"Jadarat","مساندة في التوظيف، بناء السير الذاتية، التقييم والاختبارات المهنية، والربط بالفرص الوظيفية في القطاعين العام والخاص.":"Assistance with recruitment, CVs, professional assessment and public and private sector opportunities.","تجهيز المؤهلات والخبرات والسيرة الذاتية المحدثة.":"Prepare qualifications, experience and an updated CV.","منصة اعتماد":"Etimad","إرشاد في إدارة الميزانيات، المنافسات والمشتريات الحكومية، العقود، المستحقات المالية، والمدفوعات.":"Guidance on budgets, government procurement, tenders, contracts, dues and payments.","تجهيز رقم المنافسة أو العقد وتفاصيل الاستفسار أو الإجراء.":"Prepare tender or contract reference and enquiry details.","الضمان الاجتماعي المطور":"Developed Social Security","إرشاد ومساندة في دراسة الأهلية والاستحقاق ومتابعة المعاشات وبرامج التأهيل والتمكين.":"Guidance on eligibility, pensions, rehabilitation and empowerment programmes.","تجهيز البيانات الأساسية والاعتراضات أو المستندات الداعمة إن وُجدت.":"Prepare basic details and supporting documents or objections.","حساب المواطن":"Citizen Account","مساندة في تحديث البيانات وتقديم الاعتراضات أو المستندات الداعمة وفق الضوابط المعتمدة.":"Assistance with updating data, objections and supporting documents under applicable rules.","تجهيز تفاصيل التحديث أو المستند المطلوب رفعه.":"Prepare the update details or document.","منصة سكني":"Sakani","إرشاد في برامج الدعم السكني، حجز الوحدات والأراضي السكنية، التمويل العقاري، والمستشار العقاري.":"Guidance on housing support, booking homes or land, financing and housing advice.","تحديد البرنامج السكني أو الاستحقاق المطلوب متابعته.":"Specify the housing programme or entitlement.","منصة إيجار":"Ejar","مساندة في توثيق عقود الإيجار السكنية والتجارية كسندات تنفيذية معتمدة وحفظ حقوق الأطراف.":"Assistance with residential and commercial lease documentation and protecting parties’ rights.","تجهيز بيانات المؤجر والمستأجر والوحدة العقارية وشروط العقد.":"Prepare landlord, tenant, property and contract details.","منصة إحكام":"Ehkaam","مساندة في استقبال طلبات تملك العقارات وتعديلها واستكمال إجراءات النظر فيها.":"Assistance with property ownership applications, amendments and review procedures.","تجهيز الوثائق والكروكيات والبيانات العقارية ذات الصلة.":"Prepare relevant documents, plans and property information.","منصة المركز السعودي للأعمال":"Saudi Business Center","مساندة في تأسيس وممارسة الأنشطة التجارية، حجز الأسماء التجارية، إصدار وتجديد السجلات التجارية، وفتح الملفات.":"Assistance with business formation, trade names, commercial registration and opening business records.","تجهيز النشاط التجاري والاسم المقترح وبيانات التأسيس.":"Prepare business activity, proposed name and formation details.","منصة معروف":"Maroof","مساندة في توثيق المتاجر الإلكترونية وبناء الثقة التجارية والرقمية.":"Assistance with online store verification and digital commercial trust.","تجهيز رابط المتجر أو بيانات السجل والمنصة.":"Prepare the store link or registration details.","هيئة الزكاة والضريبة والجمارك (ZATCA)":"Zakat, Tax and Customs Authority (ZATCA)","إرشاد ومساندة في الإقرارات الزكوية والضريبية، ضريبة القيمة المضافة، الفوترة الإلكترونية، والتخليص الجمركي.":"Guidance on zakat and tax filings, VAT, e-invoicing and customs clearance.","تجهيز الفترة الضريبية أو البيان الجمركي والمستندات المحاسبية.":"Prepare the relevant tax period, customs declaration or accounting documents.","الهيئة السعودية للملكية الفكرية (SAIP)":"Saudi Authority for Intellectual Property (SAIP)","مساندة في تسجيل وحماية العلامات التجارية، براءات الاختراع، حقوق المؤلف، والنماذج الصناعية.":"Assistance with trademarks, patents, copyright and industrial designs.","تجهيز وصف العلامة أو المصنف وفئة النشاط المطلوبة.":"Prepare a description of the mark or work and its category.","الهيئة العامة للمنشآت الصغيرة والمتوسطة (منشآت)":"Monsha’at (SME Authority)","الاستدلال والمساندة في الخدمات الاستشارية، التمويل، التراخيص، وبرامج دعم وتمكين رواد الأعمال والمنشآت.":"Guidance on advisory services, financing, licences and entrepreneur support programmes.","تحديد البرنامج أو الخدمة المطلوبة ووصف المنشأة.":"Specify the programme and describe the business.","تطبيق صحتي":"Sehhaty","إرشاد في حجز المواعيد الطبية، الوصفات الإلكترونية، الإجازات المرضية، الاستشارات، ونتائج الفحوصات.":"Guidance on appointments, prescriptions, sick leave, consultations and test results.","تحديد نوع الموعد أو الخدمة الصحية المطلوبة.":"Specify the health service or appointment.","منصة صحة":"Seha","مساندة في الخدمات الصحية الإلكترونية للمنشآت والكوادر والمستفيدين مثل الإجازات والتقارير والتراخيص الصحية.":"Assistance with online health services including leave, reports and licences.","تجهيز البيانات والتفاصيل المتعلقة بالخدمة الصحية.":"Prepare information relevant to the health service.","منصة مدرستي":"Madrasati","إرشاد ومساندة في متابعة التعليم عن بُعد، الدروس، الواجبات، والأنشطة التعليمية للطلاب والمعلمين وأولياء الأمور.":"Guidance on remote learning, lessons, assignments and educational activities.","تحديد المرحلة الدراسية أو نوع المساعدة المطلوبة.":"Specify the grade or assistance required.","منصة نور":"Noor","مساندة في النتائج الدراسية، التسجيل، شؤون الطلاب، والبيانات التعليمية.":"Assistance with school results, enrolment, student affairs and education records.","تجهيز بيانات الطالب والمرحلة المطلوبة دون كلمات مرور.":"Prepare student and grade details without passwords.","منصة بلدي":"Balady","مساندة في التراخيص التجارية والإنشائية، الشهادات الصحية، القرارات المساحية، وخدمات الأمانات والبلديات.":"Assistance with commercial and construction licences, health certificates, surveying and municipal services.","تجهيز بيانات الموقع أو الرخصة أو النشاط المطلوب.":"Prepare location, licence or activity details.","منصة إحسان":"Ehsan","إرشاد وتيسير الوصول إلى برامج العمل الخيري والتبرعات الموثوقة في المجالات الإنسانية والاجتماعية والتنموية.":"Guidance on trusted charity and donation programmes.","تحديد المجال أو البرنامج الخيري المطلوب الاستفسار عنه.":"Specify the charity programme or area of interest.","طباعة ملفات PDF والمستندات":"PDF and document printing","أبيض وأسود أو ملون، بمقاسات A4 وA3 وA5، مع خيارات التغليف والطباعة السريعة.":"Black and white or colour, A4/A3/A5, with binding and express printing options.","تجهيز الملف بصيغة PDF أو مستند منسّق وتحديد المقاس واللون وعدد النسخ.":"Prepare a PDF or formatted document and choose size, colour and copies.","إعداد وتنسيق الأبحاث":"Research document formatting","تنسيق وإخراج الأبحاث والتقارير وفق المتطلبات التي تزودنا بها.":"Format research papers and reports according to your requirements.","إرسال العناصر أو المسودة ودليل التنسيق أو المتطلبات الجامعية.":"Provide your draft and formatting guidelines.","العروض التقديمية":"Presentations","تنسيق عروض تقديمية منظمة بحسب موضوعك ومحتواك.":"Format structured presentations using your topic and content.","تجهيز النصوص الأساسية والمحاور أو الشرائح المطلوبة.":"Prepare key text, sections or required slides.","السير الذاتية":"CVs","إعداد أو تنسيق السيرة الذاتية حسب بياناتك والوظيفة المستهدفة.":"Prepare or format your CV for your target role.","تجهيز المؤهلات والخبرات والمهارات واللغة المطلوبة.":"Prepare qualifications, experience, skills and preferred language.","التسجيل في الجامعات والمنصات التعليمية":"University and education platform registration","مساندة وإرشاد في خطوات التسجيل وإعداد البيانات المطلوبة.":"Guidance on registration steps and preparing required information.","تجهيز البيانات الأساسية والمستندات المطلوبة دون إرسال كلمات مرور.":"Prepare basic information and supporting documents without passwords."});
const original=new WeakMap(),attrs=new WeakMap();
let translating=false;
function translateText(s){
 const t=s.trim();if(pairs[t])return s.replace(t,pairs[t]);
 // Preserve numerical values; translate known composite UI labels.
 let out=s;
 const fragments=[['في سلتك الآن:','In your cart:'],['لا يتم تحصيل مبلغ قبل اعتماد السعر.','No payment before price approval.'],['خدمات.','services.'],['خدمة.','service.'],['السلة (','Cart ('],['السعر:','Price:'],['المدة:','Turnaround:'],['الطباعة:','Printing:'],['الإنهاء','Finishing'],['لكل نسخة','per copy'],['للطلب كامل','per order'],['ر.س','SAR'],['(تقديري)','(estimate)'],['رصيد النقاط:','Points balance:'],['خصم تجريبي فقط','preview discount only'],['بعد خصم النقاط:','After points discount:'],['الإجمالي التقديري بعد الخصم:','Estimated total after discount:'],['السعر بعد المراجعة','Price after review'],['غير ملزم','non-binding'],['واتساب','WhatsApp'],['ساعات العمل:','Working hours:'],['© 2026 ركن الوسطى للخدمات والطباعة الرقمية','© 2026 Rukn Alwasata Services & Digital Printing']];
 for(const [a,b] of fragments)out=out.split(a).join(b);
 for(const [a,b] of Object.entries(pairs).sort((a,b)=>b[0].length-a[0].length)){if(a.length>=8&&out.includes(a))out=out.split(a).join(b)}
 return out;
}
function language(){
 if(translating)return;translating=true;
 try{
 document.documentElement.lang=en?'en':'ar';document.documentElement.dir=en?'ltr':'rtl';localStorage.setItem(langKey,en?'en':'ar');
 const mark=document.querySelector('.brand-mark');if(mark&&mark.textContent!==(en?'R':'ر'))mark.textContent=en?'R':'ر';
 const walk=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT);let n;
 while(n=walk.nextNode()){
 if(n.parentElement.closest('script,style,textarea,#admin-section,.official-footer'))continue;
 const prev=original.get(n);const old=prev&&n.nodeValue===prev.rendered?prev.source:n.nodeValue;
 const value=en?translateText(old):old;
 original.set(n,{source:old,rendered:value});if(n.nodeValue!==value)n.nodeValue=value;
 }
 for(const node of document.querySelectorAll('[placeholder],[aria-label],[title],[alt]')){
 if(node.closest('#admin-section'))continue;
 const old=attrs.get(node)||{};
 for(const a of ['placeholder','aria-label','title','alt']){if(!node.hasAttribute(a))continue;const now=node.getAttribute(a);const source=old[a]&&now===old[a].rendered?old[a].source:now;const value=en?translateText(source):source;old[a]={source,rendered:value};if(value!==now)node.setAttribute(a,value)}attrs.set(node,old);
 }
 for(const card of document.querySelectorAll('.service-card')){
 const title=card.querySelector('.service-title');const saved=title&&original.get(title.firstChild);
 const service=state.services.find(s=>s.title===saved?.source||s.title===title?.textContent||s.title_en===title?.textContent);
 if(!service)continue;
 for(const [selector,key] of [['.service-title','title'],['.service-desc','desc'],['.prep-box span','prep']]){const node=card.querySelector(selector)?.firstChild;if(!node||node.nodeType!==3||!service[key+'_en'])continue;const value=en?service[key+'_en']:service[key];if(node.nodeValue!==value)node.nodeValue=value;original.set(node,{source:service[key],rendered:value})}
 }
 }finally{translating=false}
}
const toggle=button('AR | EN',()=>{en=!en;language()});document.querySelector('.header-actions')?.prepend(toggle);
let pdfjsPromise,libPromise;
async function pdfjs(){if(!pdfjsPromise)pdfjsPromise=import('https://cdn.jsdelivr.net/npm/pdfjs-dist@4.10.38/build/pdf.min.mjs').then(m=>{m.GlobalWorkerOptions.workerSrc='https://cdn.jsdelivr.net/npm/pdfjs-dist@4.10.38/build/pdf.worker.min.mjs';return m});return pdfjsPromise}
async function pdflib(){if(!libPromise)libPromise=new Promise((resolve,reject)=>{const s=el('script');s.src='https://cdn.jsdelivr.net/npm/pdf-lib@1.17.1/dist/pdf-lib.min.js';s.onload=()=>resolve(window.PDFLib);s.onerror=()=>reject(Error('PDF library unavailable'));document.head.append(s)});return libPromise}
const root=$('calculator-section');if(!root)return;
const preview=el('section');preview.className='panel-card';preview.style.margin='16px auto';preview.style.maxWidth='900px';preview.append(el('h3','معاينة حية للطباعة'));
const file=el('input');file.type='file';file.accept='.pdf,image/jpeg,image/png';
const canvas=el('canvas');canvas.style.cssText='display:block;max-width:100%;height:auto;margin:16px auto;background:white;box-shadow:0 3px 16px #0002';
const status=el('p');let doc=null,page=1,selected=null,image=null,rendering=false;
async function draw(){
 if(rendering)return;rendering=true;
 try{if(doc){const p=await doc.getPage(page);const v=p.getViewport({scale:Math.min(1.6,850/p.getViewport({scale:1}).width)});canvas.width=Math.ceil(v.width);canvas.height=Math.ceil(v.height);await p.render({canvasContext:canvas.getContext('2d'),viewport:v}).promise;status.textContent=page+' / '+doc.numPages}
 else if(image){const scale=Math.min(1,850/image.width);canvas.width=image.width*scale;canvas.height=image.height*scale;canvas.getContext('2d').drawImage(image,0,0,canvas.width,canvas.height);status.textContent='1 / 1'}
 canvas.style.filter=$('calc-color').value==='bw'?'grayscale(1)':'none';canvas.style.border=$('calc-finishing').value==='spiral'?'8px dotted #555':$('calc-finishing').value==='thermal'?'6px solid #ddd':'none';canvas.style.maxWidth={A3:'100%',A4:'85%',A5:'65%'}[$('calc-size').value]||'100%';
 }finally{rendering=false}
}
async function accept(f){if(!f||f.size>20*1024*1024)throw Error('Choose a file up to 20 MB');selected=f;doc=null;image=null;page=1;
 if(f.type==='application/pdf'||f.name.toLowerCase().endsWith('.pdf')){doc=await (await pdfjs()).getDocument({data:await f.arrayBuffer(),isEvalSupported:false}).promise;if(doc.numPages>10000)throw Error('Too many pages');$('calc-pages').value=doc.numPages}
 else{image=await createImageBitmap(f);$('calc-pages').value=1}
 recalculatePrint();await draw();
 // Keep the selected original available to the existing order form, without uploading it.
 const target=$('order-attachment');if(target){const dt=new DataTransfer();dt.items.add(f);target.files=dt.files;target.dispatchEvent(new Event('change'))}
}
file.onchange=()=>accept(file.files[0]).catch(e=>showToast(e.message));
preview.append(file,canvas,status,button('السابق',async()=>{if(doc&&page>1&&!rendering){page--;await draw()}}),button('التالي',async()=>{if(doc&&page<doc.numPages&&!rendering){page++;await draw()}}));
for(const id of ['calc-color','calc-finishing','calc-size'])$(id)?.addEventListener('change',()=>draw().catch(e=>showToast(e.message)));
root.append(preview);
const conv=el('section');conv.className='panel-card';conv.style.cssText='margin:16px auto;max-width:900px';conv.append(el('h3','محول الصور وملفات PDF'));
let mode='merge',output=null,outputUrl=null;
const source=el('input');source.type='file';source.multiple=true;source.accept='.pdf,image/jpeg,image/png';
const format=el('select');format.add(new Option('PNG','image/png'));format.add(new Option('JPG','image/jpeg'));format.hidden=true;
const outputBox=el('div');
function reset(){output=null;if(outputUrl)URL.revokeObjectURL(outputUrl);outputUrl=null;outputBox.replaceChildren()}
function setMode(m){mode=m;reset();source.value='';source.multiple=m==='merge';source.accept=m==='merge'?'.pdf,image/jpeg,image/png':'.pdf';format.hidden=m==='merge'}
conv.append(button('تحويل الصور ودمج PDF',()=>setMode('merge')),button('تحويل PDF إلى صور',()=>setMode('images')),source,format,button('تنفيذ التحويل / Convert',async()=>{
 reset();const files=[...source.files];if(!files.length||files.length>20||files.reduce((n,f)=>n+f.size,0)>40*1024*1024)throw Error('Select up to 20 files / 40 MB');
 if(mode==='merge'){const L=await pdflib(),dest=await L.PDFDocument.create();for(const f of files){const bytes=await f.arrayBuffer();if(f.name.toLowerCase().endsWith('.pdf')){const src=await L.PDFDocument.load(bytes);for(const p of await dest.copyPages(src,src.getPageIndices()))dest.addPage(p)}else{const img=f.type==='image/png'?await dest.embedPng(bytes):await dest.embedJpg(bytes);const p=dest.addPage([595.28,841.89]);const scale=Math.min(555/img.width,801/img.height);p.drawImage(img,{x:(595.28-img.width*scale)/2,y:(841.89-img.height*scale)/2,width:img.width*scale,height:img.height*scale})}}output=new File([await dest.save()],'rukn-merged.pdf',{type:'application/pdf'});outputUrl=URL.createObjectURL(output);const a=el('a','تنزيل الناتج');a.href=outputUrl;a.download=output.name;outputBox.append(a)}
 else{const f=files[0],d=await (await pdfjs()).getDocument({data:await f.arrayBuffer(),isEvalSupported:false}).promise;if(d.numPages>50)throw Error('Maximum 50 pages per conversion');for(let i=1;i<=d.numPages;i++){const p=await d.getPage(i),v=p.getViewport({scale:1.5}),cv=el('canvas');cv.width=Math.ceil(v.width);cv.height=Math.ceil(v.height);if(cv.width*cv.height>16000000)throw Error('Page too large');await p.render({canvasContext:cv.getContext('2d'),viewport:v}).promise;const blob=await new Promise(resolve=>cv.toBlob(resolve,format.value,.9));const url=URL.createObjectURL(blob),a=el('a','Page '+i);a.href=url;a.download='page-'+i+(format.value==='image/png'?'.png':'.jpg');a.style.display='block';outputBox.append(a);a.addEventListener('click',()=>setTimeout(()=>URL.revokeObjectURL(url),60000),{once:true})}output=f}
}),outputBox,button('إرسال الملف للطباعة الآن',async()=>{if(!output)throw Error('Convert a file first');await accept(output);preview.scrollIntoView({behavior:'smooth'})}));root.append(conv);
language();let queued=false;new MutationObserver(()=>{if(!queued){queued=true;queueMicrotask(()=>{queued=false;language()})}}).observe(document.body,{childList:true,subtree:true,characterData:true});
})();

"""

@app.post("/api/cart/loyalty-estimate")
async def loyalty_estimate(request:Request):
    rate_limit(request,"loyalty-estimate",30,60)
    body=await request.json()
    if not isinstance(body,dict):raise HTTPException(422,"Invalid cart")
    points=body.get("points",0)
    if type(points)!=int or not 0<=points<=100000000:raise HTTPException(422,"Invalid points")
    with db() as con:
        customer=customer_actor(request,con)
        if not customer:raise HTTPException(401,"Sign in required")
        row=con.execute("SELECT points FROM loyalty_wallet WHERE customer_id=?",(customer["id"],)).fetchone()
    balance=row["points"] if row else 0
    if points>balance:raise HTTPException(422,"Insufficient points")
    estimate=cart_estimate(body.get("items"),get_state() or empty_state())
    total=estimate["total"]
    # Preview valuation: 100 points = SAR 1. No debit until real checkout is approved.
    savings=min(Decimal(total),Decimal(points)/100).quantize(Decimal(".01")) if total is not None else None
    return {"balance":balance,"points":int(savings*100) if savings is not None else 0,"discount":str(savings) if savings is not None else None,"total":str(Decimal(total)-savings) if savings is not None else None,"binding":False,"redeemed":False,"liveCheckout":False}

# Mobile distribution resources. Association is published only after the real
# Play signing certificate and package identifier are configured.
APP_ICON_SIZES=(72,96,128,144,152,192,384,512)

@app.get("/icons/{size}.png")
def app_icon_png(size:int):
    if size not in APP_ICON_SIZES:raise HTTPException(404,"Unknown icon size")
    from PIL import Image,ImageDraw
    img=Image.new("RGB",(512,512),"#851f20")
    d=ImageDraw.Draw(img)
    # Geometric brand monogram R; kept inside the Android maskable safe zone.
    d.rounded_rectangle((116,116,396,396),radius=42,outline="white",width=12)
    d.line([(192,342),(192,170),(265,170)],fill="white",width=25,joint="curve")
    d.arc((225,170,325,263),270,90,fill="white",width=25)
    d.line([(265,250),(192,250)],fill="white",width=25)
    d.line([(245,250),(326,342)],fill="white",width=25)
    out=io.BytesIO()
    img.resize((size,size),Image.Resampling.LANCZOS).save(out,"PNG")
    return Response(out.getvalue(),media_type="image/png",headers={"Cache-Control":"public, max-age=86400"})

@app.get("/.well-known/assetlinks.json")
def android_assetlinks():
    package=os.environ.get("ANDROID_PACKAGE_NAME","")
    fingerprints=[x.strip().upper() for x in os.environ.get("ANDROID_SHA256_FINGERPRINTS","").split(",") if x.strip()]
    if not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z][a-zA-Z0-9_]*)+",package) or not fingerprints or any(not re.fullmatch(r"(?:[0-9A-F]{2}:){31}[0-9A-F]{2}",x) for x in fingerprints):
        return JSONResponse([],headers={"Cache-Control":"no-store"})
    return JSONResponse([{"relation":["delegate_permission/common.handle_all_urls"],"target":{"namespace":"android_app","package_name":package,"sha256_cert_fingerprints":fingerprints}}])

def legal_page(title,arabic,english):
    from html import escape
    return HTMLResponse('<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+escape(title)+'</title><body style="font-family:Arial;line-height:1.8;max-width:760px;margin:24px auto;padding:16px"><a href="/">ركن الوسطى / Home</a><h1>'+escape(title)+'</h1><p>'+escape(arabic)+'</p><p dir="ltr" lang="en">'+escape(english)+'</p><p><a href="/privacy">Privacy / الخصوصية</a> · <a href="/terms">Terms / الشروط</a> · <a href="/account-deletion">Delete account / حذف الحساب</a></p></body></html>',headers={"Cache-Control":"no-store"})

@app.get("/privacy")
def privacy_page():
    return official_policy_page("privacy")
    return legal_page("سياسة الخصوصية / Privacy policy","تستخدم شركة ركن الوسطى بيانات الاتصال والحساب وتفاصيل الطلب والملفات اللازمة لتقديم الخدمة ومتابعتها. لا ترسل كلمات المرور الحكومية أو البنكية أو رموز التحقق. لا تتاح معالجة المدفوعات الإلكترونية حالياً. يمكنك طلب حذف الحساب من صفحة حذف الحساب. تُراجع مدة الاحتفاظ بالسجلات المطلوبة نظامياً قبل الإطلاق التجاري.","Rukn Alwasata uses account, contact, order and attachment data to process and track services. Never submit government or bank credentials or verification codes. Online payments are not currently available. Account deletion is available from the deletion page. Statutory record retention must be reviewed before commercial launch.")

@app.get("/terms")
def terms_page():
    return official_policy_page("terms")
    return legal_page("شروط الاستخدام / Terms of use","نقدم خدمات الطباعة والمساندة والإرشاد ولا نمثل جهة حكومية. يخضع الطلب لمراجعة السعر والنطاق قبل بدء التنفيذ. لا يتم تحصيل مبلغ إلكترونياً حالياً. لا ترسل محتوى غير مصرح لك بمشاركته.","We provide printing and guidance services and do not represent government agencies. Scope and price are reviewed before work begins. Online payment is currently unavailable. Submit only content you are authorised to share.")

@app.get("/account-deletion")
def account_deletion_page():
    return official_policy_page("deletion",'<form method="post" action="/account-deletion"><label>Login / معرف الحساب<input name="login" required autocomplete="username"></label><label>Password / كلمة المرور<input name="password" type="password" required autocomplete="current-password"></label><label><input type="checkbox" name="confirm" value="yes" required>Confirm deletion / تأكيد الحذف</label><button type="submit">Delete / حذف</button></form>')
    return HTMLResponse("""<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>حذف الحساب</title><body style="font-family:Arial;line-height:1.8;max-width:650px;margin:24px auto;padding:16px"><a href="/">الرئيسية / Home</a><h1>حذف الحساب / Delete account</h1><p>حذف الحساب يزيل بيانات تسجيل الدخول والجلسات والنقاط، ويزيل ربط الطلبات بالحساب. تبقى سجلات الطلبات منفصلة لمراجعة الالتزامات النظامية. العملية لا يمكن التراجع عنها.</p><p dir="ltr">Deletion removes login details, sessions and loyalty points and disconnects orders from the account. Order records remain separately for legal retention review. This cannot be undone.</p><form method="post" action="/account-deletion"><label>البريد أو معرف الحساب / Login <input name="login" required autocomplete="username"></label><p><label>كلمة المرور / Password <input name="password" type="password" required autocomplete="current-password"></label></p><label><input type="checkbox" name="confirm" value="yes" required> أوافق على الحذف النهائي / Confirm permanent deletion</label><p><button type="submit">حذف حسابي / Delete my account</button></p></form></body></html>""",headers={"Cache-Control":"no-store"})

@app.post("/account-deletion")
async def delete_customer_account(request:Request,login:str=Form(...),password:str=Form(...),confirm:str=Form(...)):
    rate_limit(request,"account-deletion",5,900)
    if confirm!="yes" or not 12<=len(password)<=256:raise HTTPException(422,"Confirmation required")
    login=customer_login_value(login)
    with db() as con:
        con.execute("BEGIN IMMEDIATE")
        row=con.execute("SELECT * FROM customers WHERE login=?",(login,)).fetchone()
        stored=row["password"] if row else password_hash("dummy","0"*32)
        if not hmac.compare_digest(password_hash(password,stored.split(":")[0]),stored) or not row:raise HTTPException(401,"Invalid credentials / بيانات الدخول غير صحيحة")
        cid=row["id"]
        state_row=con.execute("SELECT body FROM app_state WHERE id=1").fetchone()
        if state_row:
            state=json.loads(state_row["body"])
            for order in state.get("orders",[]):
                if order.get("customerId")==cid:order["customerId"]=None
            con.execute("UPDATE app_state SET body=? WHERE id=1",(json.dumps(state,ensure_ascii=False),))
        con.execute("DELETE FROM loyalty_redemptions WHERE customer_id=?",(cid,))
        con.execute("DELETE FROM loyalty_wallet WHERE customer_id=?",(cid,))
        con.execute("DELETE FROM customer_sessions WHERE customer_id=?",(cid,))
        con.execute("DELETE FROM customers WHERE id=?",(cid,))
    request.session.pop("customer_session",None)
    return legal_page("تم حذف الحساب / Account deleted","تم حذف بيانات حسابك وفصل الطلبات عنه.","Your account data was deleted and orders were disconnected.")

@app.get("/api/admin/security")
def get_owner_security(request:Request):
    require_admin(request)
    return {"username":owner_security()["username"],"email":ADMIN_EMAIL}

@app.put("/api/admin/security")
async def change_owner_security(request:Request):
    require_admin(request)
    rate_limit(request,"owner-security",5,900)
    body=await request.json()
    if not isinstance(body,dict):raise HTTPException(422,"Invalid settings")
    username=body.get("username")
    current=body.get("current_password")
    new=body.get("new_password","")
    if not isinstance(username,str) or not re.fullmatch(r"[0-9]{6,20}",username) or not isinstance(current,str) or len(current)>256 or not isinstance(new,str) or (new and not 16<=len(new)<=256):raise HTTPException(422,"Numeric username and a new password of at least 16 characters required")
    with db() as con:
        con.execute("BEGIN IMMEDIATE")
        sec=owner_security(con)
        if not owner_password_valid(current,sec):raise HTTPException(401,"كلمة المرور الحالية غير صحيحة")
        stored=password_hash(new) if new else sec["password_hash"]
        con.execute("INSERT INTO owner_security VALUES(1,?,?,?) ON CONFLICT(id) DO UPDATE SET username=excluded.username,password_hash=excluded.password_hash,version=excluded.version",(username,stored,secrets.token_hex(32)))
    request.session.clear()
    return {"ok":True,"reauthenticate":True}

# Corporate settings are separate from operational and authentication data.
with db() as con:
    con.execute("CREATE TABLE IF NOT EXISTS official_config (id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL)")
POLICIES={
"privacy":("سياسة الخصوصية وحماية البيانات","Privacy and data protection","نستخدم بيانات الحساب والتواصل والطلبات لمعالجة الخدمة. لا ترسل رقم الهوية أو صورتها أو كلمات المرور الحكومية أو رموز التحقق. يمكن طلب الوصول والتصحيح والإتلاف عبر خدمة العملاء وفق النظام والاستثناءات النظامية. تخضع مدد الاحتفاظ ونقل البيانات للمراجعة قبل الإطلاق التجاري.","We use account, contact and order data to provide services. Do not send identity documents, government passwords or verification codes. Contact customer service for access, correction or deletion requests under applicable law. Retention periods and international transfers require review before commercial launch."),
"terms":("الشروط والأحكام","Terms and conditions","نقدم خدمات الطباعة والإرشاد ولا نمثل جهة حكومية. يُراجع نطاق العمل والسعر والمدة قبل التنفيذ. لا تنتقص الشروط من حقوق المستهلك النظامية. التحصيل الإلكتروني غير متاح حالياً.","We provide printing and guidance, not government representation. Scope, price and timing are reviewed before work begins. Statutory consumer rights remain unaffected. Online collection is currently unavailable."),
"refund":("الاسترجاع والإلغاء والشكاوى","Refunds, cancellation and complaints","يمكن طلب الإلغاء قبل التنفيذ. تخضع حقوق الفسخ والاسترداد والاستثناءات للأنظمة السعودية، بما فيها المنتجات المصنوعة حسب مواصفات العميل، دون الإخلال بحقوقه في حال العيب أو عدم المطابقة. تقدم الشكوى لخدمة العملاء برقم الطلب. الهدف المقترح للرد يومان عمل والمعالجة سبعة أيام عمل، دون تقييد حق التصعيد للجهات المختصة.","Cancellation may be requested before work begins. Refund and cancellation rights and exceptions are governed by Saudi law, including custom-made products, without limiting rights for defects or nonconformity. Submit complaints to customer service with the order reference. Proposed service targets are two business days for a response and seven for resolution, without limiting escalation rights."),
"deletion":("إدارة وحذف الحساب","Manage and delete account","بعد التحقق من كلمة المرور والتأكيد، يحذف الحساب والجلسات والنقاط ويُفصل ربط الطلبات بالحساب. تبقى سجلات الطلبات وفق الالتزامات النظامية. الحذف نهائي.","After password verification and confirmation, the account, sessions and points are deleted and orders disconnected. Order records remain subject to legal retention. Deletion is permanent.")
}
POLICY_PATHS={"privacy":"/privacy","terms":"/terms","refund":"/refund-policy","deletion":"/account-deletion"}
OFFICIAL_FIELDS=("cr","vat","address_ar","address_en","verification_number","certificate_url","phone","email","maps","bank","beneficiary","iban")
def official_config():
    with db() as con:
        row=con.execute("SELECT body FROM official_config WHERE id=1").fetchone()
    saved=json.loads(row["body"]) if row else {}
    return {"details":{k:saved.get("details",{}).get(k,"") for k in OFFICIAL_FIELDS},"policies":{k:saved.get("policies",{}).get(k,{"ar":v[2],"en":v[3]}) for k,v in POLICIES.items()},"payment_preferences":saved.get("payment_preferences",{})}

@app.get("/api/admin/official-settings")
def get_official_config(request:Request):
    require_admin(request)
    return official_config()

@app.put("/api/admin/official-settings")
async def save_official_config(request:Request):
    require_admin(request)
    body=await request.json()
    if not isinstance(body,dict) or not isinstance(body.get("details"),dict) or not isinstance(body.get("policies"),dict):raise HTTPException(422,"Invalid configuration")
    d={k:checked_string(body["details"].get(k,""),500) for k in OFFICIAL_FIELDS}
    if d["cr"] and not re.fullmatch(r"[0-9]{10}",d["cr"]):raise HTTPException(422,"Invalid commercial registration")
    if d["vat"] and not re.fullmatch(r"3[0-9]{13}3",d["vat"]):raise HTTPException(422,"Invalid VAT number")
    if d["phone"]:d["phone"]=normalize_phone(d["phone"])
    if d["email"] and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+",d["email"]):raise HTTPException(422,"Invalid email")
    from urllib.parse import urlsplit
    for key in ("certificate_url","maps"):
        if d[key]:
            u=urlsplit(d[key]);host=u.hostname or ""
            allowed=host=="business.sa" or host.endswith(".business.sa") if key=="certificate_url" else host in ("maps.google.com","www.google.com","maps.app.goo.gl")
            if u.scheme!="https" or not allowed or u.username or u.password:raise HTTPException(422,"Invalid official link")
    d["iban"]=d["iban"].replace(" ","").upper()
    if d["iban"]:
        if not re.fullmatch(r"SA[0-9]{22}",d["iban"]):raise HTTPException(422,"Invalid Saudi IBAN")
        rotated=d["iban"][4:]+d["iban"][:4]
        if int("".join(str(ord(x)-55) if x.isalpha() else x for x in rotated))%97!=1:raise HTTPException(422,"Invalid IBAN checksum")
    policies={}
    for k in POLICIES:
        p=body["policies"].get(k,{})
        if not isinstance(p,dict):raise HTTPException(422,"Invalid policy")
        policies[k]={lang:checked_string(p.get(lang,""),20000) for lang in ("ar","en")}
        if not all(policies[k].values()):raise HTTPException(422,"Both languages required")
    prefs=body.get("payment_preferences",{})
    if not isinstance(prefs,dict) or any(type(v)!=bool for v in prefs.values()):raise HTTPException(422,"Invalid preferences")
    cfg={"details":d,"policies":policies,"payment_preferences":{k:prefs.get(k,False) for k in ("bank","mada","applepay","visa","tabby","tamara")}}
    with db() as con:con.execute("INSERT INTO official_config VALUES(1,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body",(json.dumps(cfg,ensure_ascii=False),))
    return cfg

def official_footer():
    from html import escape
    d=official_config()["details"]
    e=lambda v:escape(v,quote=True)
    def bilingual(ar,en):return '<span lang="ar">'+e(ar)+'</span><span lang="en" hidden>'+e(en)+'</span>'
    rows=[bilingual("شركة ركن الوسطى للخدمات والطباعة الرقمية","Rukn Al Wusta Services & Digital Printing Co."),bilingual(d["address_ar"] or "الرياض، المملكة العربية السعودية",d["address_en"] or "Riyadh, Saudi Arabia")]
    for k,ar,en in [("cr","السجل التجاري","Commercial registration"),("vat","الرقم الضريبي","VAT number")]:
        if d[k]:rows.append(bilingual(ar,en)+" "+e(d[k]))
    for k,prefix in [("phone","tel:"),("email","mailto:"),("maps","")]:
        if d[k]:rows.append('<a rel="noopener noreferrer" href="'+e(prefix+d[k])+'">'+(bilingual("خرائط جوجل","Google Maps") if k=="maps" else e(d[k]))+'</a>')
    if d["certificate_url"] and d["verification_number"]:
        rows.append('<a href="'+e(d["certificate_url"])+'" rel="noopener noreferrer" target="_blank">'+bilingual("رابط شهادة التوثيق المدخلة","Submitted verification certificate")+' '+e(d["verification_number"])+'<img src="/verification-qr.png" width="96" height="96" alt="QR"></a>')
    links=" ".join('<a href="'+POLICY_PATHS[k]+'">'+bilingual(v[0],v[1])+'</a>' for k,v in POLICIES.items())
    return '<section class="official-footer" style="display:grid;gap:10px;text-align:center;padding:24px;background:white;color:#111827;border-top:1px solid #ddd">'+"".join("<div>"+r+"</div>" for r in rows)+'<nav style="display:flex;gap:16px;justify-content:center;flex-wrap:wrap">'+links+'</nav></section>'

@app.get("/verification-qr.png")
def verification_qr():
    d=official_config()["details"]
    if not d["certificate_url"] or not d["verification_number"]:raise HTTPException(404,"Not configured")
    import qrcode
    out=io.BytesIO();qrcode.make(d["certificate_url"]).save(out,format="PNG")
    return Response(out.getvalue(),media_type="image/png",headers={"Cache-Control":"no-store"})

def official_policy_page(key,extra=""):
    from html import escape
    p=official_config()["policies"][key];ar,en=POLICIES[key][:2]
    return HTMLResponse('<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+escape(ar)+'</title><style>body{font:16px/1.9 Arial;color:#111827;background:#f7f8fa;padding:16px}main{max-width:760px;margin:auto;background:white;padding:24px;border-radius:14px}p{white-space:pre-wrap}label{display:block;margin:12px 0}input{max-width:100%;padding:8px}button{padding:10px;background:#851f20;color:white;border:0;border-radius:8px}[hidden]{display:none!important}a{color:#851f20}</style><main><a href="/">Home / الرئيسية</a> <button id="official-language" type="button">AR | EN</button><h1 lang="ar">'+escape(ar)+'</h1><h1 lang="en" hidden>'+escape(en)+'</h1><p lang="ar">'+escape(p["ar"])+'</p><p lang="en" hidden>'+escape(p["en"])+'</p>'+extra+official_footer()+'</main><script src="/official-settings.js"></script>',headers={"Cache-Control":"no-store"})

@app.get("/refund-policy")
def refund_policy():return official_policy_page("refund")

@app.get("/official-settings.js")
def official_settings_asset():return Response(OFFICIAL_JS,media_type="application/javascript",headers={"Cache-Control":"no-store"})

OFFICIAL_JS=r"""
(()=>{
const toggle=document.getElementById('official-language');
function lang(){const en=localStorage.getItem('rukn-language')==='en';if(toggle){document.documentElement.lang=en?'en':'ar';document.documentElement.dir=en?'ltr':'rtl'}for(const n of document.querySelectorAll('.official-footer [lang],main > [lang],main form [lang]'))n.hidden=n.lang!==(en?'en':'ar')}
if(toggle)toggle.onclick=()=>{localStorage.setItem('rukn-language',localStorage.getItem('rukn-language')==='en'?'ar':'en');lang()};
lang();if(!location.pathname.startsWith('/admin')){if(!toggle)new MutationObserver(lang).observe(document.documentElement,{attributes:true,attributeFilter:['lang']});return}
const dash=document.getElementById('admin-dashboard-box');if(!dash)return;
const el=(tag,t)=>{const n=document.createElement(tag);if(t)n.textContent=t;return n};
const button=(t)=>{const b=el('button',t);b.type='button';b.className='btn btn-outline btn-sm';return b};
const tabs=el('div'),security=button('الأمان وتغيير كلمة المرور'),official=button('التوثيق والسياسات والدفع'),panel=el('section');panel.className='panel-card';panel.hidden=true;tabs.append(security,official);dash.prepend(tabs,panel);
function sync(){tabs.hidden=typeof state==='undefined'||state.adminSession?.role!=='owner';if(tabs.hidden)panel.hidden=true}new MutationObserver(sync).observe(dash,{attributes:true,attributeFilter:['style']});sync();
function field(label,value='',type='text'){const l=el('label',label),n=el(type==='textarea'?'textarea':'input');n.className='form-control';if(type!=='textarea')n.type=type;else n.rows=7;n.value=value;l.append(n);panel.append(l);return n}
function submit(title,fn){const b=button(title),status=el('p');status.setAttribute('role','alert');b.onclick=async()=>{b.disabled=true;try{await fn();status.textContent='تم الحفظ'}catch(e){status.textContent=e.message;status.style.color='#991b1b'}finally{b.disabled=false}};panel.append(b,status)}
async function open(title,fn){panel.hidden=false;panel.replaceChildren(el('h3',title));try{await fn()}catch(e){panel.append(el('p',e.message))}}
security.onclick=()=>open('الأمان وتغيير كلمة المرور',async()=>{const c=await apiRequest('/api/admin/security');const u=field('اسم المستخدم الرقمي',c.username),p=field('كلمة المرور الحالية','','password'),n=field('كلمة المرور الجديدة (16 حرفاً على الأقل، أو فارغة)','','password');submit('حفظ وإعادة تسجيل الدخول',async()=>{await apiRequest('/api/admin/security',{method:'PUT',body:JSON.stringify({username:u.value,current_password:p.value,new_password:n.value})});location.replace('/admin')})});
official.onclick=()=>open('التوثيق والسياسات والدفع',async()=>{const c=await apiRequest('/api/admin/official-settings'),d={},p={},prefs={};for(const [k,label] of Object.entries({cr:'السجل التجاري',vat:'الرقم الضريبي',address_ar:'العنوان الوطني بالعربية',address_en:'National address in English',verification_number:'رقم التوثيق',certificate_url:'رابط شهادة منصة الأعمال',phone:'خدمة العملاء',email:'البريد الرسمي',maps:'خرائط جوجل',bank:'البنك',beneficiary:'المستفيد',iban:'الآيبان التجاري'}))d[k]=field(label,c.details[k]);panel.append(el('p','خيارات الدفع التالية تفضيلات إعداد فقط؛ لا يتم تحصيل أي مبلغ قبل ربط بوابة معتمدة.'));
for(const [k,label] of Object.entries({bank:'تحويل بنكي',mada:'مدى',applepay:'Apple Pay',visa:'Visa',tabby:'تابي',tamara:'تمارا'})){const l=el('label',label),n=el('input');n.type='checkbox';n.checked=!!c.payment_preferences[k];l.prepend(n);panel.append(l);prefs[k]=n}
for(const [k,label] of Object.entries({privacy:'الخصوصية',terms:'الشروط',refund:'الاسترجاع والشكاوى',deletion:'حذف الحساب'})){panel.append(el('h4',label));p[k]={ar:field('العربية',c.policies[k].ar,'textarea'),en:field('English',c.policies[k].en,'textarea')}}
submit('حفظ الإعدادات',async()=>{await apiRequest('/api/admin/official-settings',{method:'PUT',body:JSON.stringify({details:Object.fromEntries(Object.entries(d).map(([k,v])=>[k,v.value])),policies:Object.fromEntries(Object.entries(p).map(([k,v])=>[k,{ar:v.ar.value,en:v.en.value}])),payment_preferences:Object.fromEntries(Object.entries(prefs).map(([k,v])=>[k,v.checked]))})})})});
})();
"""
