#!/usr/bin/env python3
"""Standalone OIDC CLI for Jarvis 4 Kernel Vault + Inbox (anti-MITM key-bound).

How it works:
  1. Generates a fresh ephemeral P-256 keypair (`clientKey`) in RAM / ~/.cache/jarvis-oidc.json (0600).
  2. Starts a standard Google OAuth 2.0 OIDC Authorization Code + PKCE flow with:
       nonce = base64url(SHA256("jarvis-oidc-cert:" + clientKey))
     Google's RS256 private key signs `nonce` inside the `id_token`, cryptographically binding
     your Google identity to this machine's `clientKey` so no MITM proxy/router can substitute keys.
  3. Sends `{ idToken, request }` (with fresh P-256 PoP signature) to `<router>/api/oidc/exchange`.
     Kernel `minter` verifies Google's RS256 `id_token` + `nonce` + PoP and returns a short-lived
     `minter`-signed `oidc-session-cert`.
  4. With that cert, this machine can:
       - `names`: list available keys in `default_stores` (+ any Face ID-approved conversation grants)
       - `pull KEY...`: pull keys sealed end-to-end by air-gapped `secrets` to a fresh one-shot
         ephemeral P-256 `replyKey` (router/proxies never see plaintext secrets)
       - `request <intent> --body '{...}'`: file a signed Inbox elevation request for Face ID approval
       - `requests`: list your pending Inbox requests

Requirements: Python 3.10+ and `cryptography` (no other third-party deps).
"""
import argparse
import base64
import hashlib
import http.server
import json
import os
import secrets
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

OIDC_NONCE_PREFIX = b"jarvis-oidc-cert:"
AVIARY_SEAL_INFO = b"aviary/vault-secrets"
DEFAULT_SESSION_PATH = os.path.expanduser("~/.cache/jarvis-oidc-session.json")


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def b64s(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def pub_b64(priv: ec.EllipticCurvePrivateKey) -> str:
    return b64s(
        priv.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
    )


def sign_p256_raw(priv: ec.EllipticCurvePrivateKey, payload: bytes) -> str:
    """Signs payload with ECDSA P-256 SHA-256 in IEEE P1363 (r||s 64-byte) base64 format (matches jarvis_sig)."""
    der = priv.sign(payload, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return b64s(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def sign_doc(priv: ec.EllipticCurvePrivateKey, obj: dict) -> dict:
    payload = json.dumps(obj, separators=(",", ":"), sort_keys=True)
    return {"payload": payload, "sig": sign_p256_raw(priv, payload.encode("utf-8"))}


def open_sealed(priv: ec.EllipticCurvePrivateKey, sealed: dict, info: bytes) -> bytes:
    peer = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), base64.b64decode(sealed["e"])
    )
    raw = base64.b64decode(sealed["data"])
    shared = priv.exchange(ec.ECDH(), peer)
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(shared)
    return AESGCM(key).decrypt(raw[:12], raw[12:], None)


def post_json(url: str, body: dict) -> dict:
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "jarvis-oidc-cli/1"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        msg = e.read().decode("utf-8", errors="replace")
        raise SystemExit(f"HTTP {e.code} from {url}: {msg}")


def load_session(path: str):
    if not os.path.exists(path):
        raise SystemExit(f"no session at {path}; run `login` first")
    s = json.load(open(path))
    priv = serialization.load_pem_private_key(s["clientKeyPem"].encode("utf-8"), None)
    cert_payload = json.loads(s["cert"]["payload"])
    return s["router"], priv, s["cert"], cert_payload


def cmd_login(args):
    priv = ec.generate_private_key(ec.SECP256R1())
    client_key = pub_b64(priv)
    oidc_nonce = b64u(hashlib.sha256(OIDC_NONCE_PREFIX + client_key.encode("utf-8")).digest())

    verifier = b64u(secrets.token_bytes(32))
    challenge = b64u(hashlib.sha256(verifier.encode("ascii")).digest())
    state = b64u(secrets.token_bytes(16))

    port = args.port
    if port == 0:
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
    redirect_uri = args.redirect_uri or f"http://127.0.0.1:{port}/callback"

    params = urllib.parse.urlencode(
        {
            "client_id": args.client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": "openid email",
            "state": state,
            "nonce": oidc_nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "prompt": "select_account",
        }
    )
    auth_url = f"https://accounts.google.com/o/oauth2/v2/auth?{params}"
    print("\nOpen this URL in your browser to sign in with Google:\n")
    print(f"  {auth_url}\n")

    code = None
    if args.manual:
        pasted = input("Paste the full redirect URL (or just the `code` query param): ").strip()
        if "code=" in pasted:
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(pasted).query)
            if qs.get("state", [state])[0] != state:
                raise SystemExit("error: OAuth state mismatch")
            code = qs["code"][0]
        else:
            code = pasted
    else:
        got = {}

        class Callback(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                got["code"] = qs.get("code", [None])[0]
                got["state"] = qs.get("state", [None])[0]
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"Signed in! You can close this tab and return to your terminal.\n")

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", port), Callback)
        print(f"Waiting for browser callback on {redirect_uri} ...")
        srv.handle_request()
        if got.get("state") != state or not got.get("code"):
            raise SystemExit("error: invalid OAuth callback (missing code or state mismatch)")
        code = got["code"]

    # Exchange Google authorization code for OIDC id_token
    token_data = {
        "client_id": args.client_id,
        "code": code,
        "code_verifier": verifier,
        "grant_type": "authorization_code",
        "redirect_uri": redirect_uri,
    }
    if args.client_secret:
        token_data["client_secret"] = args.client_secret
    req = urllib.request.Request(
        "https://oauth2.googleapis.com/token",
        data=urllib.parse.urlencode(token_data).encode("utf-8"),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            tok = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raise SystemExit(f"Google token exchange failed (HTTP {e.code}): {e.read().decode()}")

    id_token = tok.get("id_token")
    if not id_token:
        raise SystemExit("error: Google token response did not include id_token")

    # Exchange id_token + clientKey PoP with kernel minter via router
    pop_doc = sign_doc(
        priv,
        {
            "kind": "oidc-exchange",
            "clientKey": client_key,
            "label": args.label,
            "nonce": b64u(secrets.token_bytes(16)),
            "ts": int(time.time()),
        },
    )
    cert = post_json(
        f"{args.router.rstrip('/')}/api/oidc/exchange",
        {"idToken": id_token, "request": pop_doc},
    )
    cp = json.loads(cert["payload"])

    os.makedirs(os.path.dirname(args.session), exist_ok=True)
    pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("utf-8")
    with open(args.session, "w") as f:
        os.chmod(args.session, 0o600)
        json.dump({"router": args.router.rstrip("/"), "clientKeyPem": pem, "cert": cert}, f, indent=2)
    print(f"ok: session {cp['conversationId']} for {cp['person']} (expires {cp['expiresAt']})")


def cmd_names(args):
    router, priv, cert, cp = load_session(args.session)
    req_doc = sign_doc(
        priv,
        {
            "kind": "aviary-secret-names",
            "sandboxId": cp["sandboxId"],
            "conversationId": cp["conversationId"],
            "nonce": b64u(secrets.token_bytes(16)),
            "ts": int(time.time()),
        },
    )
    resp = post_json(f"{router}/api/oidc/names", {"cert": cert, "request": req_doc})
    print(json.dumps(json.loads(resp["payload"]), indent=2))


def cmd_pull(args):
    router, priv, cert, cp = load_session(args.session)
    reply_priv = ec.generate_private_key(ec.SECP256R1())
    req_doc = sign_doc(
        priv,
        {
            "kind": "aviary-secret-pull",
            "sandboxId": cp["sandboxId"],
            "conversationId": cp["conversationId"],
            "nonce": b64u(secrets.token_bytes(16)),
            "ts": int(time.time()),
            "replyKey": pub_b64(reply_priv),
            "keys": args.keys,
        },
    )
    resp = post_json(f"{router}/api/oidc/pull", {"cert": cert, "request": req_doc})
    body = json.loads(resp["payload"])
    sealed = body.get("sealed")
    if not sealed:
        raise SystemExit(f"error: no sealed payload in response: {body}")
    plaintext = open_sealed(reply_priv, sealed, AVIARY_SEAL_INFO)
    print(plaintext.decode("utf-8"))


def cmd_request(args):
    router, priv, cert, cp = load_session(args.session)
    path = f"/api/oidc/requests/{args.intent}"
    body_obj = json.loads(args.body)
    body_bytes = json.dumps(body_obj, separators=(",", ":")).encode("utf-8")
    proof = sign_doc(
        priv,
        {
            "kind": "oidc-inbox",
            "sandboxId": cp["sandboxId"],
            "conversationId": cp["conversationId"],
            "method": "POST",
            "path": path,
            "bodySha256": b64u(hashlib.sha256(body_bytes).digest()),
            "nonce": b64u(secrets.token_bytes(16)),
            "ts": int(time.time()),
        },
    )
    resp = post_json(f"{router}{path}", {"cert": cert, "request": proof, "body": body_obj})
    print(json.dumps(resp, indent=2))


def cmd_requests(args):
    router, priv, cert, cp = load_session(args.session)
    path = "/api/oidc/requests/list"
    proof = sign_doc(
        priv,
        {
            "kind": "oidc-inbox",
            "sandboxId": cp["sandboxId"],
            "conversationId": cp["conversationId"],
            "method": "POST",
            "path": path,
            "bodySha256": b64u(hashlib.sha256(b"").digest()),
            "nonce": b64u(secrets.token_bytes(16)),
            "ts": int(time.time()),
        },
    )
    resp = post_json(f"{router}{path}", {"cert": cert, "request": proof})
    print(json.dumps(resp, indent=2))


def main():
    p = argparse.ArgumentParser(description="Jarvis 4 Kernel OIDC CLI (key-bound, anti-MITM)")
    p.add_argument("--session", default=DEFAULT_SESSION_PATH, help="Path to cached OIDC session JSON")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_login = sub.add_parser("login", help="Sign in with Google OIDC and mint a kernel session cert")
    p_login.add_argument("--router", required=True, help="Jarvis 4 router base URL (e.g. https://...)")
    p_login.add_argument("--client-id", required=True, help="Google OAuth 2.0 Client ID")
    p_login.add_argument("--client-secret", default=os.environ.get("GOOGLE_OAUTH_CLIENT_SECRET", ""))
    p_login.add_argument("--redirect-uri", default="")
    p_login.add_argument("--port", type=int, default=0)
    p_login.add_argument("--label", default=socket.gethostname())
    p_login.add_argument("--manual", action="store_true", help="Paste redirect URL manually (for headless SSH)")
    p_login.set_defaults(func=cmd_login)

    p_names = sub.add_parser("names", help="List available secret key names in default + granted stores")
    p_names.set_defaults(func=cmd_names)

    p_pull = sub.add_parser("pull", help="Pull specific keys (end-to-end sealed by kernel secrets)")
    p_pull.add_argument("keys", nargs="+", help="Exact key names to pull")
    p_pull.set_defaults(func=cmd_pull)

    p_req = sub.add_parser("request", help="File a signed Inbox request (e.g. unlock, grant, repo/add)")
    p_req.add_argument("intent", help="Inbox intent (unlock, grant, repo/add, repo/remove, restore)")
    p_req.add_argument("--body", default="{}", help="JSON request body")
    p_req.set_defaults(func=cmd_request)

    p_reqs = sub.add_parser("requests", help="List your pending Inbox requests")
    p_reqs.set_defaults(func=cmd_requests)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
