import os,sys,tempfile,sqlite3
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
with tempfile.TemporaryDirectory() as tmp:
 root=Path(tmp)/'live';os.environ.update(RUKN_DATA_DIR=str(root),APP_ENV='production',ALLOW_TEST_ORDERS='1',ADMIN_EMAIL='owner@example.test',ADMIN_PASSWORD='synthetic-only-password-123',SESSION_SECRET='x'*48)
 from fastapi.testclient import TestClient
 import app,maintenance
 c=TestClient(app.app,base_url='https://rukn.test');assert c.get('/').status_code==200;assert c.get('/healthz').json()['liveCheckout'] is False;assert c.get('/api/admin/state').status_code==401;assert c.post('/api/customer/register',json={}).status_code==503;assert c.post('/api/contact',json={}).status_code==503
 assert c.post('/api/orders',data={'name':'Synthetic','mobile':'0500000000','services_summary':'Print','details':'Test','department':'printing','consent':'yes'}).status_code==503
 r=c.post('/api/admin/login',json={'email':app.ADMIN_EMAIL,'password':app.ADMIN_PASSWORD});assert r.status_code==200 and 'secure' in r.headers['set-cookie'].lower();assert c.get('/api/admin/state').status_code==200
 fid='a'*32;(root/'private_uploads'/fid).write_bytes(b'test attachment');app.update_state(lambda s:s['orders'].append({'ref':'synthetic','attachmentId':fid}))
 arc=Path(tmp)/'backup.zip';dest=Path(tmp)/'restored';assert maintenance.backup(root,arc)=={'orders':1,'referenced_files':1};assert maintenance.restore(arc,dest)=={'orders':1,'referenced_files':1};assert (dest/'private_uploads'/fid).read_bytes()==b'test attachment'
 try:maintenance.restore(arc,dest);raise AssertionError('Overwriting refused')
 except ValueError:pass
 (root/'private_uploads'/fid).unlink()
 try:maintenance.backup(root,Path(tmp)/'missing.zip');raise AssertionError('Missing file should fail')
 except ValueError:pass
 print('PASS: restricted public preview, private admin, secure cookie, real submissions disabled, backup/restore, missing-file detection, no overwrite')
