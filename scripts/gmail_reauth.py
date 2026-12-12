#!/usr/bin/env python3
"""Renew the cached WorkBuddy Google OAuth token used by the SIEM Gmail connector.

Starts a loopback OAuth redirect server, prints only a local start URL, and writes
the renewed token file back with mode 600. No credential values are ever printed
or written to the repository. Requires an interactive Google consent in a browser.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CFG = json.loads((ROOT / "config/siem.settings.json").read_text(encoding="utf-8"))
CRED = Path(str(CFG.get("google_oauth_credentials", "~/.workbuddy/secrets/google-oauth-credentials.json"))).expanduser()
TOKENS = Path(str(CFG.get("google_tokens", "~/.config/google-calendar-mcp/tokens.json"))).expanduser()
AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"

STATE = secrets.token_urlsafe(18)
DONE = threading.Event()
RESULT = {"status": "pending"}


def load_cached():
    cfg = json.loads(CRED.read_text(encoding="utf-8"))
    client = cfg.get("installed", cfg.get("web", {}))
    saved = json.loads(TOKENS.read_text(encoding="utf-8")) if TOKENS.exists() else {}
    scopes = str(saved.get("scope", "")).split()
    if not scopes:
        scopes = ["https://www.googleapis.com/auth/gmail.labels",
                  "https://www.googleapis.com/auth/gmail.modify",
                  "https://www.googleapis.com/auth/gmail.send"]
    return client, saved, scopes


def authorize_url(client: dict, scopes: list[str], port: int) -> str:
    params = {"client_id": client.get("client_id", ""),
              "redirect_uri": f"http://localhost:{port}/callback",
              "response_type": "code", "scope": " ".join(scopes),
              "access_type": "offline", "prompt": "consent", "state": STATE}
    return AUTH_URL + "?" + urllib.parse.urlencode(params)


def exchange(client: dict, code: str, port: int, saved: dict) -> None:
    payload = urllib.parse.urlencode({
        "code": code, "client_id": client.get("client_id", ""),
        "client_secret": client.get("client_secret", ""),
        "redirect_uri": f"http://localhost:{port}/callback",
        "grant_type": "authorization_code"}).encode()
    req = urllib.request.Request(client.get("token_uri", "https://oauth2.googleapis.com/token"),
                                 data=payload,
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req, timeout=15) as response:
        fresh = json.loads(response.read())
    merged = dict(saved)
    merged["access_token"] = fresh["access_token"]
    merged["token_type"] = fresh.get("token_type", "Bearer")
    merged["scope"] = fresh.get("scope", " ".join(saved.get("scope", "").split()))
    merged["expiry_date"] = int(time.time() * 1000) + int(fresh.get("expires_in", 3600)) * 1000
    if fresh.get("refresh_token"):
        merged["refresh_token"] = fresh["refresh_token"]
    if fresh.get("refresh_token_expires_in") is not None:
        merged["refresh_token_expires_in"] = fresh["refresh_token_expires_in"]
    TOKENS.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(TOKENS), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(merged, handle, indent=2)
    os.chmod(str(TOKENS), 0o600)
    RESULT.update({"status": "authorized", "scopes": len(str(merged.get("scope", "")).split()),
                   "refresh_token_renewed": bool(fresh.get("refresh_token"))})


def make_handler(client: dict, scopes: list[str], port: int, saved: dict):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _send(self, status: int, body: str):
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body.encode("utf-8"))

        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/start":
                self.send_response(302)
                self.send_header("Location", authorize_url(client, scopes, port))
                self.end_headers()
                return
            if parsed.path != "/callback":
                return self._send(404, "Not found")
            args = urllib.parse.parse_qs(parsed.query)
            if args.get("state", [""])[0] != STATE:
                return self._send(400, "Invalid state")
            if not args.get("code"):
                return self._send(400, "Authorization declined")
            try:
                exchange(client, args["code"][0], port, saved)
                self._send(200, "Authorization complete. You can close this tab.")
            except Exception as exc:
                RESULT.update({"status": "failed", "reason": type(exc).__name__})
                self._send(500, "Token exchange failed.")
            finally:
                DONE.set()
    return Handler


def main() -> int:
    ap = argparse.ArgumentParser(description="Renew cached Google OAuth token for the SIEM Gmail connector")
    ap.add_argument("--port", type=int, default=8791)
    ap.add_argument("--timeout", type=int, default=300, help="seconds to wait for consent")
    args = ap.parse_args()
    if not CRED.exists():
        print("cached OAuth client file is missing")
        return 2
    client, saved, scopes = load_cached()
    server = ThreadingHTTPServer(("127.0.0.1", args.port),
                                 make_handler(client, scopes, args.port, saved))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"Open http://127.0.0.1:{args.port}/start in your browser to authorize Gmail access")
    print(f"Waiting up to {args.timeout}s for consent (no credential values are printed)")
    DONE.wait(args.timeout)
    server.shutdown()
    print("status:", RESULT["status"])
    for key in ("scopes", "refresh_token_renewed", "reason"):
        if key in RESULT:
            print(f"{key}: {RESULT[key]}")
    return 0 if RESULT["status"] == "authorized" else 1


if __name__ == "__main__":
    raise SystemExit(main())
