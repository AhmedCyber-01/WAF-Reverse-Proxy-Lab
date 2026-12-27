"""A tiny web app. It has no protection of its own, so the WAF does the work."""
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NAME = os.environ["NAME"]


class App(BaseHTTPRequestHandler):
    def reply(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        path = self.path.split("?")[0]
        status = {"/error": 500, "/busy": 503}.get(path, 200)
        if path == "/slow":
            time.sleep(4)
        body = f"{NAME}\n".encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except BrokenPipeError:
            pass  # the proxy already gave up waiting

    do_GET = do_POST = reply


ThreadingHTTPServer(("", 8000), App).serve_forever()
