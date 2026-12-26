"""Runs the real script against a fake HTTPS OPNsense and a fake execd."""
import base64
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

SCRIPT = os.path.join(os.path.dirname(__file__), "..", "opnsense-block.py")
IP = "203.0.113.7"


def make_cert(folder, name):
    cert, key = (os.path.join(folder, name + ext) for ext in (".pem", ".key"))
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=opnsense-test", "-addext", "subjectAltName=IP:127.0.0.1",
         "-keyout", key, "-out", cert],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return cert, key


class FakeOPNsense(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        s = self.server
        s.calls.append((self.path, body, self.headers["Authorization"]))
        status = s.replies.pop(0) if s.replies else "done"
        out = json.dumps({"status": status}).encode()
        self.send_response(200)  # like the real API, 200 even on failure
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):
        pass


class ActiveResponseTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.cert, key = make_cert(cls.tmp.name, "server")
        cls.other_cert, _ = make_cert(cls.tmp.name, "other")
        cls.server = HTTPServer(("127.0.0.1", 0), FakeOPNsense)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cls.cert, key)
        cls.server.socket = ctx.wrap_socket(cls.server.socket, server_side=True)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.addClassCleanup(cls.server.server_close)
        cls.addClassCleanup(cls.server.shutdown)

    def setUp(self):
        self.server.calls, self.server.replies = [], []
        self.log = os.path.join(self.tmp.name, "ar.log")
        open(self.log, "w").close()

    def run_ar(self, command="add", data=None, answer="continue", **conf):
        """Act as execd. Return (exit code, handshake message or None, log)."""
        settings = {"url": f"https://127.0.0.1:{self.server.server_port}",
                    "alias": "WAZUH_BLOCKLIST", "key": "k", "secret": "s",
                    "cafile": self.cert, "whitelist": ["10.0.0.0/8"], **conf}
        path = os.path.join(self.tmp.name, "conf.json")
        with open(path, "w") as f:
            json.dump(settings, f)
        env = {**os.environ, "OPNSENSE_AR_CONF": path, "OPNSENSE_AR_LOG": self.log}
        p = subprocess.Popen([sys.executable, SCRIPT], env=env, text=True,
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        watchdog = threading.Timer(30, p.kill)
        watchdog.start()
        try:
            alert = {"data": {"srcip": IP} if data is None else data}
            p.stdin.write(json.dumps({"version": 1, "command": command,
                                      "parameters": {"alert": alert}}) + "\n")
            p.stdin.flush()  # stdin stays open, as with execd
            line = p.stdout.readline()
            if line:
                p.stdin.write(json.dumps({"version": 1, "command": answer}) + "\n")
                p.stdin.flush()
            code = p.wait()
        finally:
            watchdog.cancel()
            p.stdin.close()
            p.stdout.close()
        with open(self.log, encoding="utf-8") as f:
            return code, json.loads(line) if line else None, f.read()

    def test_add_blocks_then_registers_timeout(self):
        code, handshake, log = self.run_ar()
        self.assertEqual(code, 0)
        self.assertEqual(self.server.calls, [(
            "/api/firewall/alias_util/add/WAZUH_BLOCKLIST", {"address": IP},
            "Basic " + base64.b64encode(b"k:s").decode())])
        self.assertEqual(handshake["command"], "check_keys")
        self.assertEqual(handshake["parameters"]["keys"], [IP])
        self.assertIn(f"add {IP} -> done", log)

    def test_abort_is_not_an_error(self):
        code, _, log = self.run_ar(answer="abort")
        self.assertEqual(code, 0)
        self.assertNotIn("ERROR", log)

    def test_delete_has_no_handshake(self):
        code, handshake, _ = self.run_ar("delete")
        self.assertEqual((code, handshake), (0, None))
        self.assertIn("/delete/", self.server.calls[0][0])

    def test_http_200_with_failed_status_is_a_failure(self):
        self.server.replies = ["failed"] * 3
        code, handshake, log = self.run_ar()
        self.assertEqual((code, handshake), (1, None))
        self.assertEqual(len(self.server.calls), 3)
        self.assertIn("status=failed", log)

    def test_retry_recovers(self):
        self.server.replies = ["failed", "done"]
        code, _, _ = self.run_ar("delete")
        self.assertEqual((code, len(self.server.calls)), (0, 2))

    def test_whitelisted_subnet_is_skipped(self):
        code, handshake, log = self.run_ar(data={"srcip": "::ffff:10.1.2.3"})
        self.assertEqual((code, handshake, self.server.calls), (0, None, []))
        self.assertIn("SKIP 10.1.2.3", log)

    def test_suricata_src_ip(self):
        code, _, _ = self.run_ar(data={"src_ip": IP})
        self.assertEqual((code, self.server.calls[0][1]), (0, {"address": IP}))

    def test_invalid_or_missing_ip_makes_no_call(self):
        for data in ({"srcip": "1.2.3.4; reboot"}, {}):
            with self.subTest(data=data):
                code, _, log = self.run_ar(data=data)
                self.assertEqual((code, self.server.calls), (1, []))
                self.assertIn("ERROR", log)

    def test_untrusted_certificate_never_receives_the_key(self):
        code, _, log = self.run_ar(cafile=self.other_cert)
        self.assertEqual((code, self.server.calls), (1, []))
        self.assertIn("CERTIFICATE_VERIFY_FAILED", log)

    def test_plain_http_is_refused(self):
        code, _, log = self.run_ar(url="http://127.0.0.1:1")
        self.assertEqual(code, 1)
        self.assertIn("must use https", log)


if __name__ == "__main__":
    unittest.main()
