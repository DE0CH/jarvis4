//! Public OIDC Vault + Inbox routes on the router (`/api/oidc/*`):
//!
//! - `POST /api/oidc/exchange` -> forwards `{ idToken, request }` to `minter` (`POST /oidc/exchange`).
//!   The router is untrusted: `minter` verifies Google's RS256 `idToken`, checks `nonce == H(clientKey)`,
//!   and signs an `oidc-session-cert` with its root-signed kernel roster key.
//! - `POST /api/oidc/names`, `POST /api/oidc/pull`, `POST /api/oidc/grants/drop` -> forwards `{ cert, request }`
//!   directly to `secrets` (`POST /aviary/{names,pull,grants/drop}`). Secrets seals pulled keys directly to
//!   the caller's ephemeral P-256 `replyKey`, so the router never sees plaintext secrets.
//! - `POST /api/oidc/requests/{intent}` & `POST /api/oidc/requests/list` -> verifies the `minter`-signed
//!   `oidc-session-cert` and fresh P-256 PoP signature by `clientKey`, then files or lists Inbox requests
//!   for this OIDC caller (so Deyao can review and approve elevation with Face ID in Jarvis Key iOS).

use crate::http::Registrar;
use crate::inbox::{Caller, INTENTS, InboxItem};
use crate::kernel::kernel_error;
use crate::router::Router;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jarvis_go::GoTime;
use jarvis_nethttp::{Req, W, write_error, write_json};
use jarvis_sig::{Doc, strict_json, verify};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const MAX_CLOCK_SKEW_SECS: i64 = 300;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct OidcCertPayload {
    kind: String,
    sandbox_id: String,
    conversation_id: String,
    #[allow(dead_code)]
    person: String,
    #[allow(dead_code)]
    image: String,
    sandbox_key: String,
    #[allow(dead_code)]
    issued_at: String,
    expires_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct OidcInboxProof {
    kind: String,
    sandbox_id: String,
    conversation_id: String,
    method: String,
    path: String,
    body_sha256: String,
    nonce: String,
    ts: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct OidcInboxEnvelope {
    cert: Doc,
    request: Doc,
    #[serde(default)]
    body: Option<Value>,
}

fn proxy_kernel(r: &Router, w: &mut W, req: &mut Req, role: &str, path: &str) {
    let Some(k) = r.kernel.as_ref() else {
        return write_error(w, 503, "kernel is not configured on this router");
    };
    let raw = req.read_body(1 << 20);
    let body: Value = match serde_json::from_slice::<Value>(&raw) {
        Ok(v) if v.is_object() => v,
        _ => return write_error(w, 400, "request body must be a JSON object"),
    };
    match k.call(role, "POST", path, Some(&body)) {
        Ok(resp) => {
            w.set_header("Content-Type", "application/json");
            w.write_header(200);
            w.write(&resp);
        }
        Err(e) => {
            if let Some(ke) = kernel_error(&e) {
                write_error(w, ke.status, &ke.msg);
            } else {
                write_error(w, 502, &format!("{role} unreachable: {e:#}"));
            }
        }
    }
}

fn verify_oidc_inbox(
    r: &Router,
    env: &OidcInboxEnvelope,
    method: &str,
    path: &str,
    body_bytes: &[u8],
) -> Result<OidcCertPayload, (u16, String)> {
    let Some(k) = r.kernel.as_ref() else {
        return Err((503, "kernel is not configured on this router".into()));
    };
    let minter_id = k
        .identity("minter")
        .map_err(|e| (503, format!("minter identity unavailable: {e:#}")))?;
    if !verify(
        &minter_id.signing_key,
        env.cert.payload.as_bytes(),
        &env.cert.sig,
    ) {
        return Err((403, "cert isn't signed by the serving minter".into()));
    }
    let cert: OidcCertPayload = strict_json(env.cert.payload.as_bytes())
        .map_err(|e| (400, format!("bad oidc cert: {e}")))?;
    if cert.kind != "oidc-session-cert"
        || cert.sandbox_id.is_empty()
        || cert.conversation_id.is_empty()
        || cert.sandbox_key.is_empty()
    {
        return Err((400, "malformed oidc cert".into()));
    }
    let Some(exp) = GoTime::parse(&cert.expires_at) else {
        return Err((400, "oidc cert expiresAt is not RFC3339".into()));
    };
    let now = GoTime::now();
    if now.after(&exp) {
        return Err((403, "oidc cert has expired".into()));
    }
    if !verify(
        &cert.sandbox_key,
        env.request.payload.as_bytes(),
        &env.request.sig,
    ) {
        return Err((403, "request isn't signed by certified clientKey".into()));
    }
    let proof: OidcInboxProof = strict_json(env.request.payload.as_bytes())
        .map_err(|e| (400, format!("bad oidc inbox proof: {e}")))?;
    if proof.kind != "oidc-inbox"
        || proof.sandbox_id != cert.sandbox_id
        || proof.conversation_id != cert.conversation_id
        || proof.nonce.is_empty()
    {
        return Err((403, "proof identity does not match oidc cert".into()));
    }
    if (now.unix() - proof.ts).abs() > MAX_CLOCK_SKEW_SECS {
        return Err((403, "proof timestamp expired or skewed".into()));
    }
    let want_hash = URL_SAFE_NO_PAD.encode(Sha256::digest(body_bytes));
    if proof.method != method || proof.path != path || proof.body_sha256 != want_hash {
        return Err((403, "proof does not match request method, path, or body".into()));
    }
    Ok(cert)
}

pub fn register_oidc(reg: &mut Registrar) {
    reg.public_fn("POST /api/oidc/exchange", |r, w, req| {
        proxy_kernel(r, w, req, "minter", "/oidc/exchange");
    });
    reg.public_fn("POST /api/oidc/names", |r, w, req| {
        proxy_kernel(r, w, req, "secrets", "/aviary/names");
    });
    reg.public_fn("POST /api/oidc/pull", |r, w, req| {
        proxy_kernel(r, w, req, "secrets", "/aviary/pull");
    });
    reg.public_fn("POST /api/oidc/grants/drop", |r, w, req| {
        proxy_kernel(r, w, req, "secrets", "/aviary/grants/drop");
    });

    reg.public_fn("POST /api/oidc/requests/list", |r, w, req| {
        let raw = req.read_body(1 << 20);
        let env: OidcInboxEnvelope = match serde_json::from_slice(&raw) {
            Ok(v) => v,
            Err(e) => return write_error(w, 400, &format!("bad oidc envelope: {e}")),
        };
        let cert = match verify_oidc_inbox(r, &env, "POST", "/api/oidc/requests/list", b"") {
            Ok(c) => c,
            Err((code, msg)) => return write_error(w, code, &msg),
        };
        let caller = Caller {
            kind: "oidc".into(),
            session: cert.conversation_id,
        };
        let items: Vec<InboxItem> = r
            .inbox()
            .into_iter()
            .filter(|it| it.caller == caller)
            .collect();
        write_json(
            w,
            200,
            &json!({"requests": items, "batches": r.inbox_batches(Some(&caller))}),
        );
    });

    for it in INTENTS {
        let route_path = format!("/api/oidc/requests/{it}");
        reg.public_fn(&format!("POST {route_path}"), move |r, w, req| {
            let raw = req.read_body(1 << 20);
            let env: OidcInboxEnvelope = match serde_json::from_slice(&raw) {
                Ok(v) => v,
                Err(e) => return write_error(w, 400, &format!("bad oidc envelope: {e}")),
            };
            let body_bytes = match &env.body {
                Some(v) => serde_json::to_vec(v).unwrap_or_default(),
                None => b"{}".to_vec(),
            };
            let cert = match verify_oidc_inbox(r, &env, "POST", &route_path, &body_bytes) {
                Ok(c) => c,
                Err((code, msg)) => return write_error(w, code, &msg),
            };
            let caller = Caller {
                kind: "oidc".into(),
                session: cert.conversation_id,
            };
            r.file_intent(w, "POST", &route_path, it, caller, &body_bytes, None);
        });
    }
}
