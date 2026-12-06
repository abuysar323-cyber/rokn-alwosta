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
