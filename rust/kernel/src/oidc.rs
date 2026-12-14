//! OIDC identity exchange on `minter` (`POST /oidc/exchange`): verifies a Google OIDC RS256 `id_token` whose `nonce`
//! cryptographically commits to the caller's ephemeral P-256 `clientKey`, verifies live proof-of-possession of
//! `clientKey`, and mints a short-lived `oidc-session-cert` signed by `minter`'s root-signed kernel roster key.
//!
//! Why this lives on `minter` (not `secrets`):
//! - `secrets` stays `egress: "none"` (100% air-gapped from the internet).
//! - `minter` already has outbound HTTPS (`:443`) to fetch Google's JWKS and already has a root-signed roster key.
//! - Anti-MITM: Google's private key signs `nonce = base64url(SHA256("jarvis-oidc-cert:" + clientKey))` inside
//!   `id_token`, so no proxy/router can substitute its own `clientKey` or decrypt `secrets`'s ECDH-sealed replies.

use crate::secrets::aviary::{MAX_CLOCK_SKEW_SECS, SpawnCertPayload};
use crate::serve::{Answer, Server, fail, handle, log};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use jarvis_go::GoTime;
use jarvis_sig::{Component, Doc, strict_json, verify};
use rand_core::{OsRng, RngCore as _};
use rsa::{BigUint, RsaPublicKey};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Google's OIDC JWKS endpoint.
pub const GOOGLE_JWKS_URL: &str = "https://www.googleapis.com/oauth2/v3/certs";
/// Prefix hashed with `clientKey` to form the expected OIDC `nonce` claim.
pub const OIDC_NONCE_PREFIX: &str = "jarvis-oidc-cert:";
/// Signed cert `kind` minted by `minter` for OIDC-verified callers.
pub const OIDC_CERT_KIND: &str = "oidc-session-cert";
/// Roster role trusted by `secrets` for `oidc-session-cert` documents.
pub const OIDC_CERT_ROLE: &str = "minter";
/// Maximum age (seconds) of an `id_token`'s `iat` claim accepted for exchange.
pub const MAX_ID_TOKEN_AGE_SECS: i64 = 600;
/// Default OIDC session cert TTL (1 hour).
pub const DEFAULT_CERT_TTL_SECS: i64 = 3600;
/// Maximum OIDC session cert TTL (8 hours).
pub const MAX_CERT_TTL_SECS: i64 = 8 * 3600;
/// Minimum OIDC session cert TTL (5 minutes).
pub const MIN_CERT_TTL_SECS: i64 = 300;
/// How long fetched JWKS keys are cached before refreshing.
const JWKS_CACHE_TTL: Duration = Duration::from_secs(3600);

/// Computes the expected OIDC `nonce` claim for a given base64-encoded uncompressed P-256 `clientKey`.
pub fn expected_oidc_nonce(client_key: &str) -> String {
    let mut h = Sha256::new();
    h.update(OIDC_NONCE_PREFIX.as_bytes());
    h.update(client_key.as_bytes());
    URL_SAFE_NO_PAD.encode(h.finalize())
}

/// Configuration for `POST /oidc/exchange` (loaded from env on `minter`).
#[derive(Debug, Clone)]
pub struct OidcConfig {
    pub allowed_audiences: BTreeSet<String>,
    pub allowed_emails: BTreeSet<String>,
    pub allowed_issuers: BTreeSet<String>,
    pub cert_ttl_secs: i64,
}

impl OidcConfig {
    pub fn from_env() -> Self {
        let split = |name: &str| -> BTreeSet<String> {
            std::env::var(name)
                .unwrap_or_default()
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        };
        let allowed_audiences = split("OIDC_ALLOWED_AUDIENCES");
        let mut allowed_emails: BTreeSet<String> = split("OIDC_ALLOWED_EMAILS")
            .into_iter()
            .map(|e| e.to_ascii_lowercase())
            .collect();
        if allowed_emails.is_empty() {
            allowed_emails.insert("chendeyao000@gmail.com".into());
        }
        let mut allowed_issuers = split("OIDC_ALLOWED_ISSUERS");
        if allowed_issuers.is_empty() {
            allowed_issuers.insert("https://accounts.google.com".into());
            allowed_issuers.insert("accounts.google.com".into());
        }
        let cert_ttl_secs = std::env::var("OIDC_CERT_TTL_SECS")
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .unwrap_or(DEFAULT_CERT_TTL_SECS)
            .clamp(MIN_CERT_TTL_SECS, MAX_CERT_TTL_SECS);
        Self {
            allowed_audiences,
            allowed_emails,
            allowed_issuers,
            cert_ttl_secs,
        }
    }
}

/// Source of RS256 JWKS public keys (abstracted for offline unit tests).
pub trait JwksSource: Send + Sync {
    fn key(&self, kid: &str) -> anyhow::Result<RsaPublicKey>;
}

/// Live HTTP JWKS fetcher with 1-hour in-memory cache and single refresh on unknown `kid`.
pub struct HttpJwks {
    url: String,
    http: reqwest::blocking::Client,
    cache: Mutex<(BTreeMap<String, RsaPublicKey>, Option<Instant>)>,
}

impl HttpJwks {
    pub fn google() -> Self {
        Self::new(GOOGLE_JWKS_URL)
    }

    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            http: reqwest::blocking::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .unwrap_or_default(),
            cache: Mutex::new((BTreeMap::new(), None)),
        }
    }

    fn fetch_keys(&self) -> anyhow::Result<BTreeMap<String, RsaPublicKey>> {
        let resp = self
            .http
            .get(&self.url)
            .send()
            .map_err(|e| fail(502, format!("JWKS fetch failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(fail(502, format!("JWKS HTTP {}", resp.status().as_u16())));
        }
        let body = resp
            .bytes()
            .map_err(|e| fail(502, format!("JWKS read failed: {e}")))?;
        parse_jwks(&body)
    }
}

impl JwksSource for HttpJwks {
    fn key(&self, kid: &str) -> anyhow::Result<RsaPublicKey> {
        {
            let g = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if g.1.is_some_and(|at| at.elapsed() < JWKS_CACHE_TTL)
                && let Some(k) = g.0.get(kid)
            {
                return Ok(k.clone());
            }
        }
        let fresh = self.fetch_keys()?;
        let found = fresh.get(kid).cloned();
        {
            let mut g = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            *g = (fresh, Some(Instant::now()));
        }
        found.ok_or_else(|| fail(403, format!("unknown OIDC signing key kid={kid}")))
    }
}

/// Parses a standard JWKS JSON document into a map of `kid -> RsaPublicKey`.
pub fn parse_jwks(raw: &[u8]) -> anyhow::Result<BTreeMap<String, RsaPublicKey>> {
    #[derive(Deserialize)]
    struct Jwks {
        #[serde(default)]
        keys: Vec<Jwk>,
    }
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Jwk {
        kty: String,
        kid: String,
        n: String,
        e: String,
    }
    let jwks: Jwks =
        serde_json::from_slice(raw).map_err(|e| fail(502, format!("bad JWKS JSON: {e}")))?;
    let mut out = BTreeMap::new();
    for k in jwks.keys {
        if k.kty != "RSA" || k.kid.is_empty() || k.n.is_empty() || k.e.is_empty() {
            continue;
        }
        let (Ok(nb), Ok(eb)) = (URL_SAFE_NO_PAD.decode(&k.n), URL_SAFE_NO_PAD.decode(&k.e)) else {
            continue;
        };
        if let Ok(pk) = RsaPublicKey::new(BigUint::from_bytes_be(&nb), BigUint::from_bytes_be(&eb)) {
            out.insert(k.kid, pk);
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ExchangeHttpReq {
    pub id_token: String,
    pub request: Doc,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ExchangePopPayload {
    kind: String,
    client_key: String,
    #[serde(default)]
    label: String,
    nonce: String,
    ts: i64,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
struct JwtHeader {
    alg: String,
    kid: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
struct IdTokenClaims {
    iss: String,
    aud: serde_json::Value,
    sub: String,
    email: String,
    email_verified: bool,
    nonce: String,
    iat: i64,
    exp: i64,
}

fn valid_p256_pub(b64: &str) -> bool {
    STANDARD
        .decode(b64)
        .ok()
        .and_then(|b| p256::PublicKey::from_sec1_bytes(&b).ok())
        .is_some()
}

fn sanitize_label(label: &str) -> String {
    let clean: String = label
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
        .take(48)
        .collect();
    if clean.is_empty() {
        "oidc".into()
    } else {
        format!("oidc:{clean}")
    }
}

fn random_hex(nbytes: usize) -> String {
    let mut b = vec![0u8; nbytes];
    OsRng.fill_bytes(&mut b);
    let mut s = String::with_capacity(nbytes * 2);
    for byte in b {
        use std::fmt::Write as _;
        let _ = write!(s, "{byte:02x}");
    }
    s
}

/// Verifies OIDC `id_token` + P-256 PoP and mints `minter`-signed `oidc-session-cert` documents.
pub struct OidcExchanger {
    cfg: OidcConfig,
    jwks: Box<dyn JwksSource>,
    now: Arc<dyn Fn() -> GoTime + Send + Sync>,
    /// Replay guard: `SHA256(id_token) -> exp` unix seconds.
    used_tokens: Mutex<BTreeMap<String, i64>>,
}

impl OidcExchanger {
    pub fn new(cfg: OidcConfig, jwks: Box<dyn JwksSource>) -> Self {
        Self {
            cfg,
            jwks,
            now: Arc::new(GoTime::now),
            used_tokens: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn with_clock(mut self, now: Arc<dyn Fn() -> GoTime + Send + Sync>) -> Self {
        self.now = now;
        self
    }

    pub fn exchange(&self, c: &Component, req: &ExchangeHttpReq) -> anyhow::Result<Doc> {
        if self.cfg.allowed_audiences.is_empty() {
            return Err(fail(
                503,
                "OIDC exchange is not configured (set OIDC_ALLOWED_AUDIENCES on minter)",
            ));
        }

        // 1. Parse & verify client's P-256 proof-of-possession first (fails fast before any network JWKS call).
        let pop: ExchangePopPayload = strict_json(req.request.payload.as_bytes())
            .map_err(|e| fail(400, format!("bad exchange request: {e}")))?;
        if pop.kind != "oidc-exchange" || pop.nonce.is_empty() || !valid_p256_pub(&pop.client_key) {
            return Err(fail(400, "malformed oidc-exchange request fields"));
        }
        if !verify(
            &pop.client_key,
            req.request.payload.as_bytes(),
            &req.request.sig,
        ) {
            return Err(fail(403, "request isn't signed by clientKey"));
        }
        let now = (self.now)();
        let now_unix = now.unix();
        if (now_unix - pop.ts).abs() > MAX_CLOCK_SKEW_SECS {
            return Err(fail(403, "exchange request timestamp expired or skewed"));
        }

        // 2. Verify RS256 OIDC id_token signature & claims.
        let parts: Vec<&str> = req.id_token.trim().split('.').collect();
        if parts.len() != 3 {
            return Err(fail(400, "idToken is not a JWT"));
        }
        let (Ok(hb), Ok(pb), Ok(sig)) = (
            URL_SAFE_NO_PAD.decode(parts[0]),
            URL_SAFE_NO_PAD.decode(parts[1]),
            URL_SAFE_NO_PAD.decode(parts[2]),
        ) else {
            return Err(fail(400, "idToken has invalid base64url encoding"));
        };
        let hdr: JwtHeader = serde_json::from_slice(&hb).unwrap_or_default();
        if hdr.alg != "RS256" || hdr.kid.is_empty() {
            return Err(fail(403, "idToken must use RS256 with a kid"));
        }
        let pk = self.jwks.key(&hdr.kid)?;
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let digest = Sha256::digest(signing_input.as_bytes());
        pk.verify(rsa::Pkcs1v15Sign::new::<Sha256>(), &digest, &sig)
            .map_err(|_| fail(403, "idToken RS256 signature verification failed"))?;

        let claims: IdTokenClaims = serde_json::from_slice(&pb)
            .map_err(|e| fail(400, format!("idToken payload invalid JSON: {e}")))?;
        if !self.cfg.allowed_issuers.contains(&claims.iss) {
            return Err(fail(403, "idToken issuer is not allowed"));
        }
        let aud_ok = match &claims.aud {
            serde_json::Value::String(s) => self.cfg.allowed_audiences.contains(s),
            serde_json::Value::Array(arr) => arr
                .iter()
                .filter_map(serde_json::Value::as_str)
                .any(|s| self.cfg.allowed_audiences.contains(s)),
            _ => false,
        };
        if !aud_ok {
            return Err(fail(403, "idToken audience is not allowed"));
        }
        let email = claims.email.trim().to_ascii_lowercase();
        if !claims.email_verified || !self.cfg.allowed_emails.contains(&email) {
            return Err(fail(403, "idToken email is not verified or not allowed"));
        }
        if claims.exp <= now_unix {
            return Err(fail(403, "idToken has expired"));
        }
        if claims.iat > now_unix + 60 || now_unix - claims.iat > MAX_ID_TOKEN_AGE_SECS {
            return Err(fail(403, "idToken is too old; sign in again"));
        }

        // 3. Anti-MITM binding: Google's signed `nonce` MUST match SHA256("jarvis-oidc-cert:" + clientKey).
        let want_nonce = expected_oidc_nonce(&pop.client_key);
        if claims.nonce != want_nonce {
            return Err(fail(
                403,
                "idToken nonce does not bind clientKey (possible MITM or mismatched session)",
            ));
        }

        // 4. One-time replay guard on id_token hash.
        let tok_hash = URL_SAFE_NO_PAD.encode(Sha256::digest(req.id_token.trim().as_bytes()));
        {
            let mut used = self.used_tokens.lock().unwrap_or_else(|e| e.into_inner());
            used.retain(|_, exp| *exp > now_unix);
            if used.contains_key(&tok_hash) {
                return Err(fail(409, "idToken was already exchanged"));
            }
            used.insert(tok_hash, claims.exp);
        }

        // 5. Mint short-lived `oidc-session-cert` signed by `minter`'s kernel roster key.
        let session_id = format!("oidc-{}", random_hex(8));
        let exp_time = GoTime::from_unix(now_unix + self.cfg.cert_ttl_secs);
        let cert = SpawnCertPayload {
            kind: OIDC_CERT_KIND.into(),
            sandbox_id: session_id.clone(),
            conversation_id: session_id.clone(),
            person: email.clone(),
            image: sanitize_label(&pop.label),
            sandbox_key: pop.client_key.clone(),
            issued_at: now.rfc3339(),
            expires_at: exp_time.rfc3339(),
        };
        log(&format!(
            "minter: minted oidc-session-cert {} for {} ({}, ttl={}s)",
            session_id, email, cert.image, self.cfg.cert_ttl_secs
        ));
        Ok(c.signer.sign_json(&cert)?)
    }
}

/// Mounts `POST /oidc/exchange` on `minter`.
pub fn register(s: &Arc<Server>, ex: Arc<OidcExchanger>) {
    let s2 = s.clone();
    handle(s, "POST /oidc/exchange", move |req: ExchangeHttpReq| {
        Ok(Answer::Doc(ex.exchange(&s2.c, &req)?))
    });
}
