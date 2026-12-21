import http.server,ssl
class H(http.server.BaseHTTPRequestHandler):
    def do(self):
        n=int(self.headers.get('Content-Length') or 0); b=self.rfile.read(n)
        open('got-'+self.path.strip('/').replace('/','_')[:20],'a').write(str(self.headers.get('Authorization'))+' '+b.decode('latin1')+'\n')
        self.send_response(200); self.send_header('Content-Length','2'); self.end_headers(); self.wfile.write(b'ok')
    do_GET=do_POST=do
    def log_message(self,*a): pass
s=http.server.ThreadingHTTPServer(('127.0.0.1',8443),H); c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain('c.pem','k.pem'); s.socket=c.wrap_socket(s.socket,server_side=True); s.serve_forever()
