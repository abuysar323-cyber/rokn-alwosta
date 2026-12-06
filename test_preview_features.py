import os
import tempfile
import base64
import io

# Never use the mounted production database during tests.
os.environ["RUKN_DATA_DIR"] = tempfile.mkdtemp(prefix="rukn-test-")
os.environ["APP_ENV"] = "development"
os.environ["SESSION_SECRET"] = "isolated-tests-only-" * 4
os.environ["ADMIN_EMAIL"] = "test@example.invalid"
os.environ["ADMIN_PASSWORD"] = "isolated-test-password"
os.environ["ALLOW_TEST_ORDERS"] = "0"

from fastapi.testclient import TestClient
from PIL import Image
from app import app, db, empty_state, update_state

def test_extensions():
    with TestClient(app) as c:
        assert c.get("/healthz").status_code == 200
        assert c.get("/").status_code == 200
        assert c.get("/admin").status_code == 200
        assert c.get("/api/admin/features").status_code == 401
        assert c.put("/api/admin/features", json={}).status_code == 401
        assert c.post("/api/admin/media", json={}).status_code == 401
        assert c.get("/api/admin/branch-qr/0").status_code == 401
        assert c.get("/api/customer/loyalty").status_code == 401
        assert c.get("/admin/receipt/unknown").status_code == 401
        assert c.post("/api/admin/login",json={"email":os.environ["ADMIN_EMAIL"],"password":os.environ["ADMIN_PASSWORD"]}).status_code == 200
        with db() as conn:
            conn.execute("INSERT INTO team VALUES(?,?,?,?,?,?,?,?,?)",("worker@example.invalid","Worker","unused","staff",'["orders_assigned"]',"printing","0501234567",1,"test"))
        cfg={"packages":[{"title":"Test package","price":"10","description":"Example"}],"discounts":[{"code":"TEST","percent":10}],"specialists":[{"email":"worker@example.invalid","categories":["printing","student"]}],"branches":[{"name":"Test branch","url":"https://example.invalid"}],"support":{"phone":"0501234567","hours":"9-5"},"bot_url":""}
        r=c.put("/api/admin/features",json=cfg)
        assert r.status_code == 200, r.text
        public=c.get("/api/features").json()
        assert public["packages"][0]["title"] == "Test package"
        assert len(public["specialists"][0]["categories"]) == 2
        assert "email" not in public["specialists"][0]
        assert "discounts" not in public
        assert public["liveCheckout"] is False
        update_state(lambda s:s["services"].append({"id":"test","enabled":True,"price":"100","title":"Test","category":"printing"}))
        r=c.post("/api/cart/preview-discount",json={"code":"TEST","items":[{"kind":"service","id":"test"}]})
        assert r.status_code==200,r.text
        assert r.json()["total"]=="90.00"
        assert c.post("/api/cart/preview-discount",json={"code":"NO","items":[]}).status_code==404
        assert c.post("/api/admin/media",json={"kind":"gallery","title":"invalid","data":"bad!"}).status_code==422
        image=io.BytesIO()
        Image.new("RGB",(20,20),"red").save(image,format="PNG")
        r=c.post("/api/admin/media",json={"kind":"gallery","title":"test","data":base64.b64encode(image.getvalue()).decode()})
        assert r.status_code==200,r.text
        key=r.json()["id"]
        assert c.get("/media/"+key).headers["content-type"]=="image/jpeg"
        assert c.delete("/api/admin/media/"+key).status_code==200
        assert c.get("/media/"+key).status_code==404
        assert c.get("/api/admin/branch-qr/0").headers["content-type"]=="image/png"
        assert c.get("/api/admin/branch-qr/1").status_code==200
        assert c.get("/api/admin/branch-qr/9").status_code==404
        order={"ref":"TEST-ORDER","mobile":"0501234567","servicesSummary":"Test","status":"تم استلام الطلب","priceQuote":"10","createdAt":"test"}
        update_state(lambda s:s["orders"].append(order))
        assert c.get("/admin/receipt/TEST-ORDER").status_code==200
        assert c.post("/api/track/receipt",json={"ref":"TEST-ORDER","mobile":"0509999999"}).status_code==404
        assert c.post("/api/track/receipt",json={"ref":"TEST-ORDER","mobile":"0501234567"}).status_code==200
        assert c.get("/api/bot-directory").json()["publicTeam"][0]["name"]=="Worker"
        assert c.get("/preview-features.js").status_code==200
        assert c.post("/api/admin/logout",json={}).status_code==200
        assert c.get("/api/admin/features").status_code==401

def test_atomic_loyalty_and_print_assets(monkeypatch):
    import app as module
    import json
    monkeypatch.setattr(module,"ALLOW_TEST_ORDERS",True)
    with TestClient(app) as c:
        assert c.get("/print-tools.js").status_code==200
        js=c.get("/print-tools.js").text
        assert "pdfjs-dist" in js and "pdf-lib" in js
        assert "rukn-language" in js and "document.documentElement.dir" in js
        assert '/print-tools.js' in c.get("/").text
        assert c.post("/api/customer/register",json={"login":"loyalty@example.invalid","password":"isolated-customer-password","consent":True}).status_code==200
        with db() as conn:
            cid=conn.execute("SELECT id FROM customers WHERE login=?",("loyalty@example.invalid",)).fetchone()[0]
            conn.execute("INSERT INTO loyalty_wallet VALUES(?,?)",(cid,1000))
        update_state(lambda s:s["services"].append({"id":"loyalty-test","enabled":True,"price":"100","title":"Printing","category":"printing"}))
        items=[{"kind":"service","id":"loyalty-test"}]
        r=c.post("/api/cart/loyalty-estimate",json={"items":items,"points":200})
        assert r.status_code==200,r.text
        assert r.json()["total"]=="98.00"
        assert c.get("/api/customer/loyalty").json()["points"]==1000
        data={"name":"Test customer","mobile":"0501234567","services_summary":"Printing","details":"Isolated test","department":"printing","consent":"yes","cart_items":json.dumps(items),"loyalty_points":"200","idempotency_key":"test-loyalty-key-0001"}
        r=c.post("/api/orders",data=data)
        assert r.status_code==200,r.text
        ref=r.json()["order"]["ref"]
        assert c.get("/api/customer/loyalty").json()["points"]==800
        r=c.post("/api/orders",data=data)
        assert r.status_code==200 and r.json()["order"]["ref"]==ref
        assert c.get("/api/customer/loyalty").json()["points"]==800
        assert c.post("/api/orders",data={**data,"details":"Changed request"}).status_code==409
        assert c.post("/api/orders",data={**data,"loyalty_points":"900","idempotency_key":"test-loyalty-key-0002"}).status_code==422
        assert c.get("/api/customer/loyalty").json()["points"]==800
        with db() as conn:
            assert conn.execute("SELECT COUNT(*) FROM loyalty_redemptions WHERE customer_id=?",(cid,)).fetchone()[0]==1
        assert sum(o["ref"]==ref for o in module.get_state()["orders"])==1
        monkeypatch.setattr(module,"ALLOW_TEST_ORDERS",False)
        assert c.post("/api/orders",data=data).status_code==503
        assert c.get("/api/customer/loyalty").json()["points"]==800

def test_admin_login_fallback_and_errors():
    with TestClient(app,base_url="https://testserver") as c:
        page=c.get("/admin")
        assert page.status_code==200 and 'action="/admin/sign-in"' in page.text
        assert 'id="login-error"' in page.text
        assert "no-store" in page.headers["cache-control"]
        assert c.get("/admin-login.js").status_code==200
        assert c.post("/api/admin/login",json={"email":"wrong@example.invalid","password":"wrong"}).status_code==401
        bad=c.post("/admin/sign-in",data={"email":"wrong@example.invalid","password":"wrong"})
        assert bad.status_code==401 and "بيانات الدخول غير صحيحة" in bad.text
        good=c.post("/admin/sign-in",data={"email":os.environ["ADMIN_EMAIL"],"password":os.environ["ADMIN_PASSWORD"]},follow_redirects=False)
        assert good.status_code==303 and good.headers["location"]=="/admin"
        assert "httponly" in good.headers["set-cookie"].lower()
        assert c.get("/api/admin/session").json()["authenticated"]
        assert 'id="admin-dashboard-box"' in c.get("/admin").text
        assert '/print-tools.js' not in c.get("/admin").text
        assert c.post("/api/admin/logout",json={}).status_code==200
        assert not c.get("/api/admin/session").json()["authenticated"]
        assert "caches.delete" in c.get("/sw.js").text

def test_mobile_release_resources(monkeypatch):
    import app as module
    with TestClient(app) as c:
        manifest=c.get("/manifest.json").json()
        assert manifest["display"]=="standalone"
        assert manifest["orientation"]=="portrait-primary"
        assert manifest["name"]=="شركة ركن الوسطى للخدمات والطباعة الرقمية"
        for n in (72,96,128,144,152,192,384,512):
            r=c.get(f"/icons/{n}.png")
            assert r.status_code==200
            assert Image.open(io.BytesIO(r.content)).size==(n,n)
        assert c.get("/icons/42.png").status_code==404
        monkeypatch.delenv("ANDROID_PACKAGE_NAME",raising=False)
        assert c.get("/.well-known/assetlinks.json").json()==[]
        monkeypatch.setenv("ANDROID_PACKAGE_NAME","sa.example.rukn")
        monkeypatch.setenv("ANDROID_SHA256_FINGERPRINTS",":".join(["AA"]*32))
        assert c.get("/.well-known/assetlinks.json").json()[0]["target"]["package_name"]=="sa.example.rukn"
        for path in ("/privacy","/terms","/account-deletion"):
            assert c.get(path).status_code==200
            assert path in c.get("/").text
        assert "viewport-fit=cover" in c.get("/").text
        monkeypatch.setattr(module,"ALLOW_TEST_ORDERS",True)
        login="deletion-test@example.invalid"
        password="isolated-deletion-password"
        assert c.post("/api/customer/register",json={"login":login,"password":password,"consent":True}).status_code==200
        assert c.post("/account-deletion",data={"login":login,"password":"incorrect-password","confirm":"yes"}).status_code==401
        assert c.get("/api/customer/session").status_code==200
        assert c.post("/account-deletion",data={"login":login,"password":password,"confirm":"yes"}).status_code==200
        assert c.get("/api/customer/session").status_code==401
        with db() as conn:
            assert conn.execute("SELECT COUNT(*) FROM customers WHERE login=?",(login,)).fetchone()[0]==0
        assert c.get("/healthz").json()["liveCheckout"] is False

def test_official_config_and_owner_security(monkeypatch):
    import app as module
    monkeypatch.setenv("ADMIN_USERNAME","1234567890")
    with db() as con:
        con.execute("DELETE FROM rate_hits WHERE bucket='login'")
    with TestClient(app,base_url="https://custom.example") as c:
        assert c.get("/api/admin/security").status_code==401
        assert c.get("/api/admin/official-settings").status_code==401
        assert c.post("/api/admin/login",json={"email":"1234567890","password":os.environ["ADMIN_PASSWORD"]}).status_code==200
        assert c.get("/api/admin/security").json()["username"]=="1234567890"
        cfg=c.get("/api/admin/official-settings").json()
        cfg["details"]["certificate_url"]="https://bad.example/certificate"
        assert c.put("/api/admin/official-settings",json=cfg).status_code==422
        cfg["details"]["certificate_url"]="https://business.sa/certificate/example"
        cfg["details"]["verification_number"]="test-reference"
        cfg["details"]["cr"]="1234567890"
        cfg["policies"]["refund"]["en"]="Test refund policy"
        assert c.put("/api/admin/official-settings",json=cfg).status_code==200
        assert "Test refund policy" in c.get("/refund-policy").text
        assert "/refund-policy" in c.get("/").text
        assert c.get("/verification-qr.png").headers["content-type"]=="image/png"
        assert "https://custom.example" in c.get("/sitemap.xml").text
        assert "https://custom.example" in c.get("/robots.txt").text
        assert c.get("/api/bot-directory").json()["directoryUrl"]=="https://custom.example/api/bot-directory"
        assert c.get("/healthz").json()["liveCheckout"] is False
        assert c.put("/api/admin/security",json={"username":"1234567891","current_password":"wrong","new_password":"long-isolated-password"}).status_code==401
        assert c.put("/api/admin/security",json={"username":"1234567891","current_password":os.environ["ADMIN_PASSWORD"],"new_password":"long-isolated-password"}).status_code==200
        assert not c.get("/api/admin/session").json()["authenticated"]
        assert c.post("/api/admin/login",json={"email":"1234567891","password":os.environ["ADMIN_PASSWORD"]}).status_code==401
        assert c.post("/api/admin/login",json={"email":"1234567891","password":"long-isolated-password"}).status_code==200
        assert c.get("/api/admin/security").json()["username"]=="1234567891"

def test_native_owner_reset_migration(monkeypatch):
    import app as module
    monkeypatch.setenv("ADMIN_USERNAME","9876543210")
    monkeypatch.setenv("OWNER_RESET_PASSWORD","isolated-reset-password")
    monkeypatch.setenv("OWNER_RESET_ID","isolated-reset-v1")
    module.migrate_owner_credentials()
    sec=module.owner_security()
    assert sec["username"]=="9876543210"
    assert sec["password_hash"]!="isolated-reset-password"
    assert module.owner_password_valid("isolated-reset-password",sec)
    module.migrate_owner_credentials()
    assert module.owner_security()==sec
    with db() as con:
        con.execute("DELETE FROM rate_hits WHERE bucket='login'")
    with TestClient(app,base_url="https://testserver") as c:
        page=c.get("/admin")
        assert 'method="post" action="/admin/sign-in"' in page.text
        assert '<script src="/admin-login.js' not in page.text
        assert "no-cache" in page.headers["cache-control"]
        wrong=c.post("/admin/sign-in",data={"email":"9876543210","password":"wrong"},follow_redirects=False)
        assert wrong.status_code==401
        good=c.post("/admin/sign-in",data={"email":"9876543210","password":"isolated-reset-password"},follow_redirects=False)
        assert good.status_code==303
        assert "httponly" in good.headers["set-cookie"].lower()
        assert c.get("/api/admin/session").json()["authenticated"]
        assert 'id="admin-dashboard-box"' in c.get("/admin").text
        c.post("/api/admin/logout",json={})
        assert c.post("/admin/sign-in",data={"email":os.environ["ADMIN_EMAIL"],"password":"isolated-reset-password"},follow_redirects=False).status_code==303
