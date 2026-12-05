import os,tempfile,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
with tempfile.TemporaryDirectory() as tmp:
 os.environ.update(RUKN_DATA_DIR=tmp,APP_ENV='development',ALLOW_TEST_ORDERS='1',ADMIN_EMAIL='owner@example.test',ADMIN_PASSWORD='synthetic-only-password-123',SESSION_SECRET='x'*48)
 from fastapi.testclient import TestClient
 import app
 a=TestClient(app.app); b=TestClient(app.app)
 def check(r,status=200):
  assert r.status_code==status,(r.url,r.status_code,r.text[:400]);return r.json()
 assert a.get('/').status_code==200
 check(a.get('/healthz'));check(a.get('/api/admin/state'),401)
 check(b.post('/api/admin/login',json={'email':'bad@example.test','password':app.ADMIN_PASSWORD}),401)
 check(b.post('/api/admin/login',json={'email':app.ADMIN_EMAIL,'password':app.ADMIN_PASSWORD}));check(b.get('/api/admin/session'))
 d=dict(name='Synthetic',mobile='0500000000',services_summary='Test print',details='Synthetic only',department='printing',payment_preference='quote',consent='yes')
 check(a.post('/api/orders',data={**d,'consent':''}),422)
 check(a.post('/api/orders',data=d,files={'attachment':('test.pdf',b'not pdf','application/pdf')}),415)
 o=check(a.post('/api/orders',data=d,files={'attachment':('test.pdf',b'%PDF-1.4\nsynthetic\n%%EOF','application/pdf')}))['order'];ref=o['ref']
 def change(field,value,status=200):return check(b.post('/api/admin/order-update',json={'ref':ref,'field':field,'value':value}),status)
 change('status','قيد التنفيذ',409);change('priceQuote','15.50');change('status','تم تحديد السعر والتفاصيل');change('status','قيد التنفيذ',409)
 tr=dict(ref=ref,mobile=d['mobile']);o=check(a.post('/api/orders/track',json=tr))['order'];assert 'mobile' not in o and 'attachmentId' not in o
 check(a.post('/api/orders/approve',json={**tr,'quoteVersion':0}),409)
 check(a.post('/api/orders/approve',json={**tr,'quoteVersion':o['quoteVersion']}));check(a.post('/api/orders/approve',json={**tr,'quoteVersion':o['quoteVersion']}),409)
 change('status','قيد التنفيذ');change('priceQuote','20',409);change('status','جاهز للتسليم / مكتمل')
 fid=check(b.get('/api/admin/state'))['state']['orders'][0]['attachmentId'];check(a.get('/api/admin/files/'+fid),401);assert b.get('/api/admin/files/'+fid).status_code==200
 check(b.post('/api/admin/logout',json={}));check(b.get('/api/admin/state'),401)
 with app.db() as c:assert c.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
 print('PASS: public home, authentication, private files, consent, upload validation, order state, quote version, replay rejection, price lock, SQLite integrity.')
