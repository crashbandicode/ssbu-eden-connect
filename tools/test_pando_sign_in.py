#!/usr/bin/env python3
"""Owned-fixture tests for tools/pando_sign_in.py. Nothing leaves this machine.

    python3 -I tools/test_pando_sign_in.py
"""
import base64
import contextlib
import hashlib
import http.server
import importlib.util
import io
import json
import pathlib
import tempfile
import threading
import unittest
import urllib.parse
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("pando_sign_in", HERE / "pando_sign_in.py")
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)

CLIENT = "fixture-client"
TOKEN = "fixture-access-bearer-0123456789"
SEAT_DEVICE = "0123456789abcdef00ff102030405060"


class Fixture(http.server.BaseHTTPRequestHandler):
    """An owned stand-in for the account origin: /connect and /api/oauth/token."""

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
        s = self.server
        if url.path != "/connect" or q.get("client_id") != CLIENT or q.get("code_challenge_method") != "S256":
            self.send_error(400)
            return
        redirect = urllib.parse.urlsplit(q["redirect_uri"])
        assert redirect.hostname == "127.0.0.1" and redirect.port >= 1024 and redirect.path == "/callback"
        s.challenge, s.redirect = q["code_challenge"], q["redirect_uri"]
        state = s.state_override or q["state"]
        answer = {"state": state, **({"error": "access_denied"} if s.deny else {"code": "fixture-code"})}
        self.send_response(302)
        self.send_header("Location", q["redirect_uri"] + "?" + urllib.parse.urlencode(answer))
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        s = self.server
        form = {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode()).items()}
        s.form = form
        verifier = form.get("code_verifier", "")
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        ok = (self.path == "/api/oauth/token" and form.get("grant_type") == "authorization_code"
              and form.get("code") == "fixture-code" and form.get("client_id") == CLIENT
              and form.get("redirect_uri") == s.redirect and challenge == s.challenge and not s.reject
              and form.get("device_id") == SEAT_DEVICE and form.get("device_name")
              and self.headers["User-Agent"] == helper.USER_AGENT)
        body = json.dumps({"access_token": TOKEN, "account": {"pid": 77, "username": "fixture"}} if ok else {"error": "invalid_grant"}).encode()
        self.send_response(200 if ok else 400)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Seat(http.server.BaseHTTPRequestHandler):
    """Stands in for the Switch's LAN sign-in page: its page (with the seat's device id) and one
    text/plain POST to its own path."""

    def do_GET(self):
        ok = self.path == "/acdefhjk"
        body = ("<a href='#pando-device=%s'>Sign in</a>" % SEAT_DEVICE).encode() if ok else b""
        self.send_response(200 if ok else 404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        s = self.server
        authority = "127.0.0.1:%d" % s.server_address[1]
        ok = (self.path == "/acdefhjk" and self.headers["Origin"] == "http://" + authority
              and self.headers["Host"] == authority and self.headers["Content-Type"] == "text/plain")
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if ok:
            s.received.append(body)
        self.send_response(200 if ok else 400)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


@contextlib.contextmanager
def serve(handler, **attrs):
    server = http.server.HTTPServer(("127.0.0.1", 0), handler)
    for k, v in attrs.items():
        setattr(server, k, v)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


def browser(url):
    """The operator's browser: follows the fixture's redirect to the loopback callback."""
    with contextlib.suppress(Exception):
        urllib.request.urlopen(url, timeout=10).read()


class SignIn(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def run_helper(self, args, open_url=browser, limit=20):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = helper.main(args + ["--client-id", CLIENT], open_url=open_url, limit=limit)
        self.assertNotIn(TOKEN, out.getvalue() + err.getvalue(), "the bearer is never printed")
        return code

    def fixture(self, **over):
        attrs = dict(state_override=None, deny=False, reject=False, challenge=None, redirect=None, form=None)
        attrs.update(over)
        return serve(Fixture, **attrs)

    def test_lan_seat_receives_exactly_the_import_for_its_code(self):
        with self.fixture() as account, serve(Seat, received=[]) as seat:
            server = "http://127.0.0.1:%d" % account.server_address[1]
            target = "http://127.0.0.1:%d/acdefhjk" % seat.server_address[1]
            self.assertEqual(self.run_helper([target, "--server", server]), 0)
            self.assertEqual(seat.received, [b"result=pando1:acdefhjk:" + TOKEN.encode() + b"\r\n"])
            self.assertEqual(account.form["device_name"], "Smash Switch Connect")
            self.assertEqual(account.form["device_id"], SEAT_DEVICE, "the seat's own device id")

    def test_eden_folder_gets_the_import_through_a_staged_rename(self):
        sdmc = pathlib.Path(self.tmp.name, "sdmc")
        folder = sdmc / helper.HANDOFF
        folder.mkdir(parents=True)
        self.assertEqual(self.run_helper(["--eden", str(sdmc), "--server", "http://127.0.0.1:9"]), 1,
                         "no code file: nothing is waiting")
        (folder / "pando-sign-in-code").write_text("wxvtrpnm")
        self.assertEqual(self.run_helper(["--eden", str(sdmc), "--server", "http://127.0.0.1:9"]), 1,
                         "a code file without the seat's device id is not taken")
        (folder / "pando-sign-in-code").write_text("wxvtrpnm " + SEAT_DEVICE + "\n")
        with self.fixture() as account:
            server = "http://127.0.0.1:%d" % account.server_address[1]
            self.assertEqual(self.run_helper(["--eden", str(sdmc), "--server", server]), 0)
        self.assertEqual((folder / "pando-sign-in-return").read_bytes(), b"pando1:wxvtrpnm:" + TOKEN.encode() + b"\n")
        self.assertFalse((folder / "pando-sign-in-return.part").exists())

    def test_a_foreign_state_a_denial_or_a_rejected_exchange_delivers_nothing(self):
        for over in [dict(state_override="someone-elses"), dict(deny=True), dict(reject=True)]:
            with self.subTest(**over), self.fixture(**over) as account, serve(Seat, received=[]) as seat:
                server = "http://127.0.0.1:%d" % account.server_address[1]
                target = "http://127.0.0.1:%d/acdefhjk" % seat.server_address[1]
                self.assertEqual(self.run_helper([target, "--server", server]), 1)
                self.assertEqual(seat.received, [])

    def test_the_browser_wait_is_bounded(self):
        with self.fixture() as account, serve(Seat, received=[]) as seat:
            server = "http://127.0.0.1:%d" % account.server_address[1]
            target = "http://127.0.0.1:%d/acdefhjk" % seat.server_address[1]
            self.assertEqual(self.run_helper([target, "--server", server], open_url=lambda url: None, limit=1), 1)
            self.assertEqual(seat.received, [])

    def test_plain_http_only_to_this_machine_and_only_seat_codes(self):
        self.assertEqual(self.run_helper(["http://127.0.0.1:1/acdefhjk", "--server", "http://192.0.2.1"]), 1)
        self.assertEqual(self.run_helper(["http://127.0.0.1:1/abcdefgh", "--server", "http://127.0.0.1:9"]), 1)
        self.assertEqual(helper.check_server("https://pandoproject.net/"), "https://pandoproject.net")
        self.assertEqual(helper.CLIENT_ID, "oe_q7Lm2Vx9Tc4R")


if __name__ == "__main__":
    unittest.main()
