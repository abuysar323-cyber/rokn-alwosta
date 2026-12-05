import os,tempfile,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
with tempfile.TemporaryDirectory() as tmp:
 os.environ.update(RUKN_DATA_DIR=tmp,APP_ENV='development',ALLOW_TEST_ORDERS='1',ADMIN_EMAIL='owner@example.test',ADMIN_PASSWORD='synthetic-only-password-123',SESSION_SECRET='x'*48)
 from fastapi.testclient import TestClient
 import app
 a,b=TestClient(app.app),TestClient(app.app)
 def check(r,n=200):assert r.status_code==n,(r.status_code,r.text);return r.json()
 pw='test-password-12345'; check(a.post('/api/customer/register',json={'login':'A@example.test','password':pw,'consent':True}));check(b.post('/api/customer/register',json={'login':'+966500000001','password':pw,'consent':True}));check(b.post('/api/customer/register',json={'login':'0500000001','password':pw,'consent':True}),409)
 app.update_state(lambda s:s.update(calcRates={'A4_bw':'0.50','doubleDiscount':'0.85','finishing':{'thermal':'5'}},services=[{'id':'x','enabled':True,'price':'12.25'},{'id':'y','enabled':True,'price':'عرض سعر'}]))
 item={'kind':'print','size':'A4','color':'bw','sides':'double','finishing':'thermal','finishMode':'per_batch','pages':3,'copies':2,'price':0}
 items=[item,{'kind':'service','id':'x','price':0}];estimate=check(a.post('/api/cart/estimate',json={'items':items}));assert estimate['total']=='19.80',estimate
 assert check(a.post('/api/cart/estimate',json={'items':items+[{'kind':'service','id':'y'}]}))['total'] is None
 check(a.post('/api/cart/estimate',json={'items':[{**item,'pages':-1}]}),422)
 import json
 d=dict(name='Synthetic',mobile='0500000001',services_summary='Print',details='Test',department='printing',consent='yes',cart_items=json.dumps(items));ref=check(a.post('/api/orders',data=d))['order']['ref'];assert check(a.get('/api/customer/session'))['orders'][0]['ref']==ref;assert not check(b.get('/api/customer/session'))['orders'];check(a.post('/api/customer/logout',json={}));check(a.get('/api/customer/session'),401);check(a.post('/api/customer/login',json={'login':'a@example.test','password':pw}));assert len(check(a.get('/api/customer/session'))['orders'])==1
 print('PASS: account isolation, phone normalization, logout, decimal estimates, unknown prices, client price ignored')
