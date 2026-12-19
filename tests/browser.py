"""Integration check with an isolated Chrome profile and a local HTTPS origin."""
import json, tempfile, pathlib, shutil, subprocess, ssl, threading, http.server, http.client
from playwright.sync_api import sync_playwright

class Reverse(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def do_GET(self):
        if self.path=='/rules' and 'session=ok' not in self.headers.get('Cookie',''):
            self.send_error(401)
            return
        client = http.client.HTTPConnection('127.0.0.1',8080)
        client.request(self.command,self.path,self.rfile.read(int(self.headers.get('Content-Length',0))),
                       {'Authorization':'Basic YWRtaW46'+ 'YWFh'*8,'X-ProxyPilot':'1'})
        response=client.getresponse()
        self.send_response(response.status)
        self.send_header('Content-Type', response.getheader('Content-Type','text/plain'))
        if self.path=='/':
            self.send_header('Set-Cookie','session=ok; Secure; HttpOnly; SameSite=Lax; Path=/')
        self.end_headers()
        self.wfile.write(response.read())
        client.close()
    do_POST=do_GET
    do_DELETE=do_GET

with tempfile.TemporaryDirectory() as tmp, sync_playwright() as p:
    path=pathlib.Path(tmp)
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-subj','/CN=localhost','-keyout',str(path/'key'),'-out',str(path/'cert')],check=True,stderr=subprocess.DEVNULL)
    srv=http.server.ThreadingHTTPServer(('127.0.0.1',0),Reverse)
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(path/'cert',path/'key')
    srv.socket=tls.wrap_socket(srv.socket,server_side=True)
    threading.Thread(target=srv.serve_forever,daemon=True).start()
    origin='https://localhost:'+str(srv.server_port)
    ext=shutil.copytree('extension',path/'extension')
    # Pre-grant only the local test origin instead of automating a permission dialog.
    manifest=ext/'manifest.json'
    conf=json.loads(manifest.read_text())
    conf['host_permissions']=['https://localhost/*']
    manifest.write_text(json.dumps(conf))
    b=p.chromium.launch_persistent_context(str(path/'profile'),channel='chromium',headless=True,
        args=['--ignore-certificate-errors','--disable-extensions-except='+str(ext),'--load-extension='+str(ext)])
    try:
        w=b.service_workers[0] if b.service_workers else b.wait_for_event('serviceworker',timeout=8000)
        page=b.new_page()
        page.set_default_timeout(5000)
        page.on('pageerror',lambda e: print(e))
        popup=w.url.replace('worker.js','popup.html')
        page.goto(popup)
        page.fill('#site',origin)
        page.fill('#pac',origin+'/pac/'+'b'*36+'.pac')
        page.click('#start')
        page.wait_for_timeout(1200)
        print(page.inner_text('#result'))
        page.fill('#name','example.com')
        page.click('#save')
        page.wait_for_selector('#login')
        ui=b.new_page()
        ui.goto(origin)
        ui.fill('#domain','example.org')
        ui.click('.primary')
        ui.wait_for_selector('text=Pausieren')
        setting='async()=> (await chrome.proxy.settings.get({incognito:false})).value'
        for i in range(25):
            if 'example.org' in w.evaluate(setting).get('pacScript',{}).get('data',''): break
            page.wait_for_timeout(200)
        else: raise AssertionError('No PAC update')
        page.bring_to_front()
        page.fill('#name','example.com')
        page.wait_for_selector('#save:has-text("Regel speichern")')
        page.select_option('#scope','subs')
        page.select_option('#ttl','900')
        page.click('#save')
        page.wait_for_selector('#status:has-text("gespeichert")')
        page.wait_for_selector('#save:has-text("Regel ändern")')
        page.fill('#name','other.example.org')
        page.wait_for_selector('#save:has-text("Regel speichern")')
        page.fill('#name','EXAMPLE.COM.')
        page.wait_for_selector('#save:has-text("Regel ändern")')
        assert page.input_value('#scope')=='subs'
        assert page.input_value('#ttl')=='-1'
        assert 'example.com' in w.evaluate(setting)['pacScript']['data']
        page.click('#save')
        page.wait_for_selector('#prompt:has-text("überschreiben")')
        page.click('#cancel')
        page.fill('#name','shop.example.com')
        page.click('#remove')
        page.wait_for_selector('#prompt:has-text("example.com inklusive")')
        page.click('#yes')
        page.wait_for_selector('#status:has-text("gelöscht")')
        page.fill('#name','example.com')
        page.wait_for_selector('#save:has-text("Regel speichern")')
        assert 'example.com' not in w.evaluate(setting)['pacScript']['data']
        page.click('summary')
        page.click('#stop')
        page.wait_for_selector('#start')
        assert w.evaluate(setting)['mode']!='pac_script'
    finally:
        b.close()
        srv.shutdown()
