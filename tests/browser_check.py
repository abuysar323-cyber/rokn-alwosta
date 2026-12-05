import os,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
with tempfile.TemporaryDirectory() as tmp:
 os.environ.update(RUKN_DATA_DIR=tmp,APP_ENV='development',ALLOW_TEST_ORDERS='1',ADMIN_EMAIL='owner@example.test',ADMIN_PASSWORD='synthetic-only-password-123',SESSION_SECRET='x'*48)
 from fastapi.testclient import TestClient
 from playwright.sync_api import sync_playwright
 import app
 with sync_playwright() as p:
  browser=p.chromium.launch(executable_path='/usr/bin/chromium',args=['--no-sandbox'])
  for width in (390,1440):
   client=TestClient(app.app);page=browser.new_page(viewport={'width':width,'height':900});errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
   def route(r):
    q=r.request;path=q.url.split('https://rukn.test',1)[-1];headers={k:v for k,v in q.headers.items() if k.lower() not in ('host','content-length','cookie','accept-encoding')};res=client.request(q.method,path,content=q.post_data_buffer,headers=headers);r.fulfill(status=res.status_code,headers={k:v for k,v in res.headers.items() if k not in ('content-length','content-encoding','set-cookie')},body=res.content)
   page.route('https://rukn.test/**',route);page.goto('https://rukn.test/',wait_until='networkidle');assert page.locator('#admin-section').is_hidden();assert page.evaluate('document.documentElement.scrollWidth<=innerWidth'),width
   page.goto('https://rukn.test/admin',wait_until='networkidle');page.fill('#admin-email-input',app.ADMIN_EMAIL);page.fill('#admin-passcode-input',app.ADMIN_PASSWORD);page.locator('#admin-passcode-input').press('Enter');page.wait_for_timeout(800);assert page.locator('#admin-login-box').is_hidden();assert not errors,errors
   print('PASS: browser',width,'px, no JS exceptions, email login and home admin hidden');page.close()
  browser.close()
