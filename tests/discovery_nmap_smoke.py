"""Nmap integration smoke test. Run in a container with --network none.
Only a local mock HTTP server is scanned; no camera access is needed.
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
import threading
from app.nmap_runner import version_detect
from app.scan_profiles import IDENTIFICATION_SCRIPTS
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200);self.send_header('Content-Type','text/html');self.end_headers()
        self.wfile.write(b'<html><title>UCAM mock camera</title></html>')
    def log_message(self,*args): pass
server=HTTPServer(('127.0.0.1',18080),Handler)
threading.Thread(target=server.serve_forever,daemon=True).start()
try:
    hosts=version_detect(['127.0.0.1'],'4','18080',1,90,scripts=IDENTIFICATION_SCRIPTS)
    port=hosts[0]['ports'][0]
    assert port['state']=='open'
    assert any(s['id']=='http-title' and 'UCAM mock camera' in s['output'] for s in port['scripts']),port
    print('PASS real Nmap service probing and NSE title evidence against localhost-only mock')
finally:
    server.shutdown()
