#!/usr/bin/env python3
"""Sign a Smash Switch Connect seat in to Pando, once, from this PC.

    python3 tools/pando_sign_in.py http://<address shown on the Switch>
    python3 tools/pando_sign_in.py --eden <Eden's sdmc folder>

The browser on this PC opens Pando's sign-in page. After you sign in there,
this helper receives the answer on a loopback address of this PC (PKCE S256,
state checked, at most five minutes), exchanges it for the account's access
bearer, and hands only that bearer to the seat: to the address the Switch
shows, or into Eden's SD folder. The seat seals it and keeps it across
restarts. Cookies stay in the browser; nothing is saved on this PC. The seat's
own device id (made once by the seat) is read from the seat and sent with the
exchange, so the sign-in is bound to the seat, not to this PC.

Standard library only. Written from fact documents (PROTOCOL.md); no code of
any GPL or AGPL Pando client is used.
"""
import argparse
import base64
import hashlib
import hmac
import http.server
import ipaddress
import json
import os
import pathlib
import re
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser

SERVER = "https://pandoproject.net"
# Pando's public desktop OAuth client id for loopback sign-in.
CLIENT_ID = "oe_q7Lm2Vx9Tc4R"
USER_AGENT = "SmashSwitchConnect-helper/1"
DEVICE_NAME = "Smash Switch Connect"
LIMIT = 5 * 60
CODE = re.compile(r"[acdefhjkmnprtvwx]{8}")
DEVICE = re.compile(r"[0-9a-f]{32}")
DEVICE_ON_PAGE = re.compile(rb"pando-device=([0-9a-f]{32})")
HANDOFF = pathlib.Path("ultimate", "smash-switch-connect", "operator")


class Failed(Exception):
    pass


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def pkce():
    verifier = b64url(secrets.token_bytes(48))
    challenge = b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge


def bearer_ok(value):
    return isinstance(value, str) and 16 <= len(value) <= 2048 and all(33 <= ord(c) <= 126 for c in value)


def principal(account):
    if isinstance(account, dict):
        account = account.get("pid")
    return isinstance(account, int) and not isinstance(account, bool) and account != 0


def check_server(server):
    url = urllib.parse.urlsplit(server)
    if url.scheme == "https" and url.hostname:
        return server.rstrip("/")
    # Plain HTTP only for an owned fixture on this machine.
    if url.scheme == "http" and url.hostname and ipaddress.ip_address(url.hostname).is_loopback:
        return server.rstrip("/")
    raise Failed("the account server must be https")


def seat_device_lan(target):
    """The seat's device id from its sign-in page (GET, same address)."""
    request = urllib.request.Request(target, method="GET", headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=10) as reply:
            page = reply.read(16384)
    except (urllib.error.URLError, OSError):
        raise Failed("the Switch could not be reached; is its sign-in page still open?") from None
    found = DEVICE_ON_PAGE.search(page)
    if not found:
        raise Failed("that is not a Pando sign-in address of the seat")
    return found.group(1).decode("ascii")


class Callback(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path != "/callback" or self.server.answer is not None:
            self.send_error(404)
            return
        query = urllib.parse.parse_qs(url.query)
        self.server.answer = {k: v[0] for k, v in query.items() if len(v) == 1}
        body = "Signed in. Return to the terminal.".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def browser_sign_in(server, client_id, open_url, limit):
    """Returns (code, redirect_uri, verifier) after a state-checked callback."""
    loopback = http.server.HTTPServer(("127.0.0.1", 0), Callback)
    loopback.answer = None
    loopback.timeout = 0.25
    try:
        redirect = "http://127.0.0.1:%d/callback" % loopback.server_address[1]
        state = secrets.token_urlsafe(24)
        verifier, challenge = pkce()
        url = server + "/connect?" + urllib.parse.urlencode({
            "client_id": client_id, "redirect_uri": redirect, "state": state,
            "code_challenge": challenge, "code_challenge_method": "S256"})
        print("Opening Pando's sign-in page in your browser. If it does not open, visit:\n  " + url)
        threading.Thread(target=open_url, args=(url,), daemon=True).start()
        until = time.monotonic() + limit
        while loopback.answer is None:
            if time.monotonic() >= until:
                raise Failed("no answer from the browser within five minutes")
            loopback.handle_request()
        answer = loopback.answer
    finally:
        loopback.server_close()
    if not hmac.compare_digest(answer.get("state", ""), state):
        raise Failed("the browser's answer is not for this sign-in")
    if "error" in answer or not answer.get("code"):
        raise Failed("sign-in was not completed")
    return answer["code"], redirect, verifier


def exchange(server, client_id, code, redirect, verifier, device):
    form = urllib.parse.urlencode({
        "grant_type": "authorization_code", "code": code, "client_id": client_id,
        "redirect_uri": redirect, "code_verifier": verifier,
        "device_id": device, "device_name": DEVICE_NAME}).encode("ascii")
    request = urllib.request.Request(server + "/api/oauth/token", data=form, method="POST",
                                     headers={"Content-Type": "application/x-www-form-urlencoded",
                                              "Accept": "application/json", "User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=30) as reply:
            if reply.status != 200:
                raise Failed("the account server answered %d" % reply.status)
            body = json.loads(reply.read(65536))
    except urllib.error.HTTPError as error:
        raise Failed("the account server answered %d" % error.code) from None
    except (urllib.error.URLError, ValueError, OSError):
        raise Failed("the account server could not be reached or answered badly") from None
    token = body.get("access_token") if isinstance(body, dict) else None
    if not bearer_ok(token) or not principal(body.get("account")):
        raise Failed("the account server's answer has no usable account")
    return token


def deliver_lan(target, import_line):
    url = urllib.parse.urlsplit(target)
    if url.scheme != "http" or not url.hostname or url.query or url.fragment:
        raise Failed("use the address exactly as the Switch shows it")
    ipaddress.IPv4Address(url.hostname)
    authority = url.netloc
    request = urllib.request.Request(target, data=b"result=" + import_line + b"\r\n", method="POST",
                                     headers={"Content-Type": "text/plain", "Origin": "http://" + authority})
    try:
        with urllib.request.urlopen(request, timeout=10) as reply:
            if reply.status != 200:
                raise Failed("the Switch did not take the sign-in (%d)" % reply.status)
    except urllib.error.HTTPError as error:
        raise Failed("the Switch did not take the sign-in (%d)" % error.code) from None
    except (urllib.error.URLError, OSError):
        raise Failed("the Switch could not be reached; is its sign-in page still open?") from None


def deliver_file(folder, import_line):
    staged = folder / "pando-sign-in-return.part"
    with open(staged, "xb") as out:
        out.write(import_line + b"\n")
        out.flush()
        os.fsync(out.fileno())
    os.replace(staged, folder / "pando-sign-in-return")


def main(argv=None, open_url=webbrowser.open, limit=LIMIT):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    where = parser.add_mutually_exclusive_group(required=True)
    where.add_argument("address", nargs="?", help="the address the Switch shows (http://.../xxxxxxxx)")
    where.add_argument("--eden", metavar="SDMC", help="Eden's sdmc folder (the seat that is signing in)")
    parser.add_argument("--client-id", default=os.environ.get("SSC_PANDO_CLIENT_ID", CLIENT_ID))
    parser.add_argument("--server", default=SERVER, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        server = check_server(args.server)
        if not args.client_id:
            raise Failed("no Pando client id; pass --client-id")
        if args.eden:
            folder = pathlib.Path(args.eden) / HANDOFF
            try:
                code, device = (folder / "pando-sign-in-code").read_text("ascii").split()
            except (OSError, ValueError):
                raise Failed("no Pando sign-in is waiting in Eden; choose Sign in to Pando there first") from None
        else:
            code = urllib.parse.urlsplit(args.address).path.lstrip("/")
            device = seat_device_lan(args.address) if CODE.fullmatch(code) else ""
        if not CODE.fullmatch(code) or not DEVICE.fullmatch(device):
            raise Failed("that is not a Pando sign-in address of the seat")
        auth, redirect, verifier = browser_sign_in(server, args.client_id, open_url, limit)
        token = exchange(server, args.client_id, auth, redirect, verifier, device)
        import_line = b"pando1:" + code.encode("ascii") + b":" + token.encode("ascii")
        if args.eden:
            deliver_file(folder, import_line)
        else:
            deliver_lan(args.address, import_line)
    except Failed as failure:
        print("Pando sign-in did not finish: %s." % failure, file=sys.stderr)
        return 1
    print("Signed in. The seat keeps this sign-in until you sign out.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
