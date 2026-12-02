//! Google AI Ultra / Antigravity Gemini usage tracking (`GET /api/gemini/usage`, `POST /m/api/gemini/login`).
//!
//! Aviary and Antigravity sessions restore `ANTIGRAVITY_TOKEN` on boot and push it (plus any rotation) to the router
//! over machine-signed `POST /m/api/gemini/login`. The router keeps it sealed in Postgres (`gemini-login.json`),
//! refreshes the Google OAuth access token when near expiry, and queries Cloud Code's quota endpoints on demand for
//! Jarvis 4 Settings (cached for 2 minutes, with stale fallback on transient errors).

use crate::http::Registrar;
use crate::router::Router;
use crate::state::State;
use anyhow::{Result, anyhow, bail};
use jarvis_go::GoTime;
use jarvis_nethttp::{Req, W, write_json};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::{LazyLock, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const DOC_NAME: &str = "gemini-login.json";
pub const CACHE_TTL: Duration = Duration::from_secs(120);
pub const REFRESH_MARGIN_MS: i64 = 5 * 60 * 1000;

const AGY_USER_AGENT: &str = "antigravity/1.5.20 linux/amd64";

#[derive(Debug, Clone)]
pub struct GeminiUrls {
    pub token: String,
    pub load_code_assist: String,
    pub retrieve_quota: String,
    pub retrieve_summary: String,
}

pub static GEMINI_URLS: LazyLock<RwLock<GeminiUrls>> = LazyLock::new(|| {
    RwLock::new(GeminiUrls {
        token: "https://oauth2.googleapis.com/token".into(),
        load_code_assist: "https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist".into(),
        retrieve_quota: "https://daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuota"
            .into(),
        retrieve_summary: "https://cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary"
            .into(),
    })
});

fn urls() -> GeminiUrls {
    GEMINI_URLS
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

static GEMINI_HTTP: LazyLock<reqwest::blocking::Client> = LazyLock::new(|| {
    reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap_or_default()
});

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct GeminiLogin {
    pub email: String,
    pub access_token: String,
    pub refresh_token: String,
    #[serde(rename = "clientId", skip_serializing_if = "String::is_empty")]
    pub client_id: String,
    #[serde(rename = "clientSecret", skip_serializing_if = "String::is_empty")]
    pub client_secret: String,
    #[serde(rename = "expiresAt")]
    pub expires_at_ms: i64,
    #[serde(rename = "updatedAt")]
    pub updated_at: GoTime,
    #[serde(rename = "refreshedAt")]
    pub refreshed_at: GoTime,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct QuotaWindow {
    pub id: String,
    pub label: String,
    /// Rounded integer used percentage (0..=100) for progress bars.
    pub percent: i64,
    /// Used percentage with one decimal place (0.0..=100.0).
    pub used_percent: f64,
    /// Remaining percentage with one decimal place (0.0..=100.0).
    pub remaining_percent: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resets_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageResponse {
    pub connected: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub email: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tier: String,
    pub windows: Vec<QuotaWindow>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub fetched_at: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub stale: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Default)]
struct Inner {
    doc: Option<GeminiLogin>,
    cached: Option<(Instant, UsageResponse)>,
}

#[derive(Debug, Default)]
pub struct GeminiUsage {
    mu: Mutex<Inner>,
}

fn parse_rfc3339_ms(s: &str) -> i64 {
    time::OffsetDateTime::parse(s.trim(), &time::format_description::well_known::Rfc3339)
        .map(|dt| (dt.unix_timestamp_nanos() / 1_000_000) as i64)
        .unwrap_or(0)
}

/// Parses an Antigravity `antigravity-oauth-token` JSON blob into a [`GeminiLogin`].
pub fn parse_antigravity_token(raw: &str, source: &str) -> Result<GeminiLogin> {
    let v: Value =
        serde_json::from_str(raw.trim()).map_err(|e| anyhow!("invalid token JSON: {e}"))?;
    let tok = v.get("token").unwrap_or(&v);
    let access_token = tok
        .get("access_token")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let refresh_token = tok
        .get("refresh_token")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if refresh_token.is_empty() && access_token.is_empty() {
        bail!("token JSON has neither refresh_token nor access_token");
    }
    let email = v
        .get("id_token_email")
        .or_else(|| v.get("email"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let expires_at_ms = tok
        .get("expiry")
        .and_then(Value::as_str)
        .map(parse_rfc3339_ms)
        .filter(|&ms| ms > 0)
        .or_else(|| tok.get("expires_at").and_then(Value::as_i64))
        .unwrap_or(0);
    Ok(GeminiLogin {
        email,
        access_token,
        refresh_token,
        client_id: String::new(),
        client_secret: String::new(),
        expires_at_ms,
        updated_at: GoTime::now(),
        refreshed_at: GoTime::default(),
        source: source.to_string(),
    })
}

fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

fn label_for_gemini_models(models: &[String], single_pool: bool) -> (String, String) {
    if single_pool {
        return ("gemini".into(), "Gemini".into());
    }
    let has_4 = models.iter().any(|m| m.starts_with("gemini-4"));
    let has_pro = models.iter().any(|m| m.contains("-pro"));
    let has_flash = models.iter().any(|m| m.contains("-flash"));
    if has_4 && !has_flash {
        ("gemini-4".into(), "Gemini 4".into())
    } else if has_pro && !has_flash {
        ("gemini-pro".into(), "Gemini Pro".into())
    } else if has_flash && !has_pro && !has_4 {
        ("gemini-flash".into(), "Gemini Flash".into())
    } else if let Some(first) = models.first() {
        (first.clone(), first.clone())
    } else {
        ("gemini".into(), "Gemini".into())
    }
}

/// Extracts deduplicated Gemini quota windows from `retrieveUserQuota` (and any Gemini group in
/// `retrieveUserQuotaSummary`).
pub fn extract_windows(quota: &Value, summary: Option<&Value>) -> Vec<QuotaWindow> {
    // Group `gemini-*` buckets by (resetTime, rounded remaining fraction to 0.1%).
    type PoolEntry = (f64, Option<String>, Vec<String>);
    let mut pools: BTreeMap<(String, i64), PoolEntry> = BTreeMap::new();
    if let Some(buckets) = quota.get("buckets").and_then(Value::as_array) {
        for b in buckets {
            let Some(model_id) = b.get("modelId").and_then(Value::as_str) else {
                continue;
            };
            if !model_id.starts_with("gemini-") {
                continue;
            }
            let Some(rem) = b.get("remainingFraction").and_then(Value::as_f64) else {
                continue;
            };
            if !rem.is_finite() {
                continue;
            }
            let rem = rem.clamp(0.0, 1.0);
            let reset = b
                .get("resetTime")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let key = (
                reset.clone().unwrap_or_default(),
                (rem * 1000.0).round() as i64,
            );
            let entry = pools.entry(key).or_insert_with(|| (rem, reset, Vec::new()));
            entry.2.push(model_id.to_string());
        }
    }

    let single_pool = pools.len() <= 1;
    let mut windows: Vec<QuotaWindow> = pools
        .into_values()
        .map(|(rem, reset, models)| {
            let (id, label) = label_for_gemini_models(&models, single_pool);
            let remaining_percent = round1(rem * 100.0);
            let used_percent = round1((1.0 - rem) * 100.0);
            let percent = used_percent.round() as i64;
            QuotaWindow {
                id,
                label,
                percent,
                used_percent,
                remaining_percent,
                resets_at: reset,
            }
        })
        .collect();

    // Include any Gemini group reported by retrieveUserQuotaSummary (skip 3P Claude/GPT groups).
    if let Some(groups) = summary
        .and_then(|s| s.get("groups"))
        .and_then(Value::as_array)
    {
        for g in groups {
            let name = g.get("displayName").and_then(Value::as_str).unwrap_or("");
            if !name.to_ascii_lowercase().contains("gemini") {
                continue;
            }
            let Some(buckets) = g.get("buckets").and_then(Value::as_array) else {
                continue;
            };
            for b in buckets {
                let Some(rem) = b.get("remainingFraction").and_then(Value::as_f64) else {
                    continue;
                };
                if !rem.is_finite() {
                    continue;
                }
                let rem = rem.clamp(0.0, 1.0);
                let reset = b
                    .get("resetTime")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let window_kind = b.get("window").and_then(Value::as_str).unwrap_or("");
                let label = match window_kind {
                    "5h" => "Gemini (5 h)".into(),
                    "weekly" => "Gemini (weekly)".into(),
                    _ => b
                        .get("displayName")
                        .and_then(Value::as_str)
                        .unwrap_or(name)
                        .to_string(),
                };
                let id = b
                    .get("bucketId")
                    .and_then(Value::as_str)
                    .unwrap_or(window_kind)
                    .to_string();
                let remaining_percent = round1(rem * 100.0);
                let used_percent = round1((1.0 - rem) * 100.0);
                let percent = used_percent.round() as i64;
                let duplicate = windows
                    .iter()
                    .any(|w| w.resets_at == reset && (w.used_percent - used_percent).abs() < 0.2);
                if !duplicate {
                    windows.push(QuotaWindow {
                        id,
                        label,
                        percent,
                        used_percent,
                        remaining_percent,
                        resets_at: reset,
                    });
                }
            }
        }
    }

    // Show highest-used (lowest remaining) first.
    windows.sort_by(|a, b| {
        b.used_percent
            .partial_cmp(&a.used_percent)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.id.cmp(&b.id))
    });
    windows
}

fn load_sealed(st: &State) -> Option<GeminiLogin> {
    st.db()?;
    match st.read_sealed(DOC_NAME) {
        Ok(Some(b)) => jarvis_go::unmarshal::<GeminiLogin>(&b).ok(),
        Ok(None) => None,
        Err(e) => {
            crate::logf!("[gemini-usage] read_sealed {DOC_NAME}: {e:#}");
            None
        }
    }
}

fn save_sealed(st: &State, doc: &GeminiLogin) -> Result<()> {
    if st.db().is_none() {
        return Ok(());
    }
    let body = jarvis_go::fmt::marshal_indent1(doc);
    st.write_sealed(DOC_NAME, body.as_bytes())
}

fn refresh_token(u: &GeminiUrls, doc: &mut GeminiLogin) -> Result<()> {
    if doc.refresh_token.is_empty() {
        bail!("no refresh token stored");
    }
    let client_id = if !doc.client_id.is_empty() {
        doc.client_id.clone()
    } else {
        std::env::var("GEMINI_OAUTH_CLIENT_ID").unwrap_or_default()
    };
    let client_secret = if !doc.client_secret.is_empty() {
        doc.client_secret.clone()
    } else {
        std::env::var("GEMINI_OAUTH_CLIENT_SECRET").unwrap_or_default()
    };
    if client_id.is_empty() || client_secret.is_empty() {
        bail!(
            "OAuth client credentials not configured (set GEMINI_OAUTH_CLIENT_ID/SECRET in antigravity-auth or router env)"
        );
    }
    let r = GEMINI_HTTP
        .post(&u.token)
        .form(&[
            ("client_id", client_id.as_str()),
            ("client_secret", client_secret.as_str()),
            ("refresh_token", doc.refresh_token.as_str()),
            ("grant_type", "refresh_token"),
        ])
        .send()
        .map_err(|e| anyhow!("Google OAuth refresh: {e}"))?;
    let status = r.status();
    let text = r.text().unwrap_or_default();
    if !status.is_success() {
        bail!(
            "Google OAuth refresh answered HTTP {}: {}",
            status.as_u16(),
            text.chars().take(200).collect::<String>()
        );
    }
    let v: Value = serde_json::from_str(&text).map_err(|e| anyhow!("OAuth JSON: {e}"))?;
    let access = v
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("OAuth response missing access_token"))?;
    let expires_in = v.get("expires_in").and_then(Value::as_i64).unwrap_or(3600);
    doc.access_token = access.to_string();
    doc.expires_at_ms = now_ms() + expires_in * 1000;
    doc.refreshed_at = GoTime::now();
    Ok(())
}

fn post_cloudcode(url: &str, access_token: &str, body: &Value) -> Result<(u16, Value)> {
    let r = GEMINI_HTTP
        .post(url)
        .header("Authorization", format!("Bearer {access_token}"))
        .header("Content-Type", "application/json")
        .header("User-Agent", AGY_USER_AGENT)
        .json(body)
        .send()
        .map_err(|e| anyhow!("{url}: {e}"))?;
    let status = r.status().as_u16();
    let text = r.text().unwrap_or_default();
    if status != 200 {
        return Ok((status, json!({"raw": text})));
    }
    let v: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({}));
    Ok((status, v))
}

fn fetch_live(u: &GeminiUrls, access_token: &str) -> Result<(u16, String, Vec<QuotaWindow>)> {
    let (status, assist) = post_cloudcode(
        &u.load_code_assist,
        access_token,
        &json!({"metadata": {"ideType": "ANTIGRAVITY"}}),
    )?;
    if status == 401 {
        return Ok((401, String::new(), Vec::new()));
    }
    if status != 200 {
        bail!("loadCodeAssist answered HTTP {status}");
    }
    let project = assist
        .get("cloudaicompanionProject")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("aicode-consumers");
    let tier = assist
        .get("paidTier")
        .and_then(|t| t.get("name"))
        .and_then(Value::as_str)
        .or_else(|| {
            assist
                .get("currentTier")
                .and_then(|t| t.get("name"))
                .and_then(Value::as_str)
        })
        .unwrap_or("")
        .to_string();

    let (qstatus, quota) = post_cloudcode(
        &u.retrieve_quota,
        access_token,
        &json!({"project": project}),
    )?;
    if qstatus == 401 {
        return Ok((401, String::new(), Vec::new()));
    }
    if qstatus != 200 {
        bail!("retrieveUserQuota answered HTTP {qstatus}");
    }
    let summary = post_cloudcode(
        &u.retrieve_summary,
        access_token,
        &json!({"project": project}),
    )
    .ok()
    .filter(|(s, _)| *s == 200)
    .map(|(_, v)| v);
    let windows = extract_windows(&quota, summary.as_ref());
    Ok((200, tier, windows))
}

impl GeminiUsage {
    /// Stores a pushed Antigravity OAuth token if none is stored yet, its refresh token changed, its expiry is
    /// newer, or OAuth client credentials were supplied. Returns `(updated, email)`.
    pub fn accept_token(
        &self,
        st: &State,
        raw: &str,
        client_id: &str,
        client_secret: &str,
        source: &str,
    ) -> Result<(bool, String)> {
        let mut incoming = parse_antigravity_token(raw, source)?;
        incoming.client_id = client_id.trim().to_string();
        incoming.client_secret = client_secret.trim().to_string();
        let mut g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        if g.doc.is_none() {
            g.doc = load_sealed(st);
        }
        let should_update = match &g.doc {
            None => true,
            Some(cur) => {
                (!incoming.refresh_token.is_empty() && incoming.refresh_token != cur.refresh_token)
                    || incoming.expires_at_ms > cur.expires_at_ms
                    || (cur.email.is_empty() && !incoming.email.is_empty())
                    || (!incoming.client_id.is_empty() && incoming.client_id != cur.client_id)
                    || (!incoming.client_secret.is_empty()
                        && incoming.client_secret != cur.client_secret)
            }
        };
        if !should_update {
            return Ok((
                false,
                g.doc.as_ref().map(|d| d.email.clone()).unwrap_or_default(),
            ));
        }
        let mut next = incoming;
        if let Some(cur) = &g.doc {
            if next.refresh_token.is_empty() {
                next.refresh_token = cur.refresh_token.clone();
            }
            if next.email.is_empty() {
                next.email = cur.email.clone();
            }
            if next.client_id.is_empty() {
                next.client_id = cur.client_id.clone();
            }
            if next.client_secret.is_empty() {
                next.client_secret = cur.client_secret.clone();
            }
        }
        save_sealed(st, &next)?;
        let email = next.email.clone();
        g.doc = Some(next);
        g.cached = None;
        Ok((true, email))
    }

    /// Returns current Gemini quota usage (cached for [`CACHE_TTL`] unless `force` is true).
    pub fn usage(&self, st: &State, force: bool) -> Result<UsageResponse> {
        let (mut doc, stale_candidate) = {
            let mut g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
            if !force
                && let Some((at, ref resp)) = g.cached
                && at.elapsed() < CACHE_TTL
            {
                return Ok(resp.clone());
            }
            // Reload from DB in case another replica received a newer token.
            if let Some(db_doc) = load_sealed(st) {
                let newer = g.doc.as_ref().is_none_or(|cur| {
                    db_doc.expires_at_ms > cur.expires_at_ms
                        || db_doc.refresh_token != cur.refresh_token
                });
                if newer {
                    g.doc = Some(db_doc);
                }
            }
            let stale = g.cached.as_ref().map(|(_, r)| r.clone());
            (g.doc.clone(), stale)
        };

        let Some(ref mut login) = doc else {
            return Ok(UsageResponse {
                connected: false,
                email: String::new(),
                tier: String::new(),
                windows: Vec::new(),
                fetched_at: String::new(),
                stale: false,
                error: String::new(),
            });
        };

        let u = urls();
        let mut token_changed = false;
        if login.access_token.is_empty() || login.expires_at_ms <= now_ms() + REFRESH_MARGIN_MS {
            if let Err(e) = refresh_token(&u, login) {
                return Self::stale_or_err(stale_candidate, e);
            }
            token_changed = true;
        }

        let live = match fetch_live(&u, &login.access_token) {
            Ok((401, _, _)) if !login.refresh_token.is_empty() => {
                if let Err(e) = refresh_token(&u, login) {
                    return Self::stale_or_err(stale_candidate, e);
                }
                token_changed = true;
                fetch_live(&u, &login.access_token)
            }
            other => other,
        };

        if token_changed {
            if let Err(e) = save_sealed(st, login) {
                crate::logf!("[gemini-usage] save_sealed: {e:#}");
            }
            let mut g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
            g.doc = Some(login.clone());
        }

        let (status, tier, windows) = match live {
            Ok(x) => x,
            Err(e) => return Self::stale_or_err(stale_candidate, e),
        };
        if status != 200 {
            return Self::stale_or_err(
                stale_candidate,
                anyhow!("Google quota API answered HTTP {status}"),
            );
        }

        let resp = UsageResponse {
            connected: true,
            email: login.email.clone(),
            tier,
            windows,
            fetched_at: GoTime::now().rfc3339(),
            stale: false,
            error: String::new(),
        };
        let mut g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        g.cached = Some((Instant::now(), resp.clone()));
        Ok(resp)
    }

    fn stale_or_err(stale: Option<UsageResponse>, err: anyhow::Error) -> Result<UsageResponse> {
        if let Some(mut prev) = stale {
            prev.stale = true;
            prev.error = crate::util::err_text(&err);
            return Ok(prev);
        }
        Err(err)
    }
}

fn extract_push_payload(body: &[u8]) -> Result<(String, String, String)> {
    let v: Value = serde_json::from_slice(body).map_err(|e| anyhow!("invalid JSON body: {e}"))?;
    let client_id = v
        .get("clientId")
        .or_else(|| v.get("client_id"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let client_secret = v
        .get("clientSecret")
        .or_else(|| v.get("client_secret"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if let Some(t) = v.get("token") {
        if let Some(s) = t.as_str() {
            return Ok((s.to_string(), client_id, client_secret));
        }
        if t.is_object() && v.get("auth_method").is_none() && v.get("id_token_email").is_none() {
            return Ok((t.to_string(), client_id, client_secret));
        }
    }
    Ok((
        String::from_utf8_lossy(body).into_owned(),
        client_id,
        client_secret,
    ))
}

fn handle_push(r: &Router, w: &mut W, body: &[u8], source: &str) {
    let (raw, client_id, client_secret) = match extract_push_payload(body) {
        Ok(p) => p,
        Err(e) => {
            write_json(w, 400, &json!({"error": crate::util::err_text(&e)}));
            return;
        }
    };
    match r
        .gemini
        .accept_token(&r.st, &raw, &client_id, &client_secret, source)
    {
        Ok((updated, email)) => {
            if updated {
                crate::logf!("[gemini-usage] stored Gemini login for {email} from {source}");
            }
            write_json(
                w,
                200,
                &json!({"ok": true, "updated": updated, "email": email}),
            );
        }
        Err(e) => write_json(w, 400, &json!({"error": crate::util::err_text(&e)})),
    }
}

pub fn register_gemini_usage(reg: &mut Registrar) {
    reg.app("GET /api/gemini/usage", |r, w, req: &mut Req| {
        let force = req.query("refresh") == "1" || req.query("refresh") == "true";
        match r.gemini.usage(&r.st, force) {
            Ok(resp) => write_json(w, 200, &resp),
            Err(e) => write_json(w, 502, &json!({"error": crate::util::err_text(&e)})),
        }
    });

    reg.app("POST /api/gemini/login", |r, w, req: &mut Req| {
        let body = req.read_body(64 << 10);
        handle_push(r, w, &body, "app");
    });

    // Machine route: Aviary / Antigravity sessions push their Antigravity OAuth token through $JARVIS_URL/api/gemini/login.
    // Registered before sessionapi.rs's `/m/api/` catch-all.
    reg.m("POST /m/api/gemini/login", |r, w, _req, machine, body| {
        let sid = match r.machine_session(machine) {
            Ok(s) => s,
            Err(e) => {
                write_json(w, 403, &json!({"error": format!("{e:#}")}));
                return;
            }
        };
        let allowed = r.st.do_(|d| {
            d.sessions.get(&sid).is_some_and(|s| {
                s.harness == "aviary"
                    || s.harness == "antigravity"
                    || s.stores
                        .as_ref()
                        .is_some_and(|st| st.iter().any(|n| n == "antigravity-auth"))
            })
        });
        if !allowed {
            write_json(
                w,
                403,
                &json!({"error": "only aviary or antigravity sessions may push a Gemini login"}),
            );
            return;
        }
        handle_push(r, w, body, &format!("session:{sid}"));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_antigravity_token_json() {
        let raw = json!({
            "auth_method": "oauth",
            "id_token_email": "chendeyao000@gmail.com",
            "token": {
                "access_token": "ya29.test",
                "refresh_token": "1//refresh",
                "expires_in": 3599,
                "expiry": "2026-12-02T05:00:00Z",
                "token_type": "Bearer"
            }
        })
        .to_string();
        let doc = parse_antigravity_token(&raw, "session:s1").expect("valid antigravity token");
        assert_eq!(doc.email, "chendeyao000@gmail.com");
        assert_eq!(doc.access_token, "ya29.test");
        assert_eq!(doc.refresh_token, "1//refresh");
        assert!(doc.expires_at_ms > 0);
        assert!(parse_antigravity_token("{}", "test").is_err());
    }

    #[test]
    fn deduplicates_shared_gemini_quota_pool_and_skips_3p_models() {
        let quota = json!({
            "buckets": [
                {"modelId": "claude-opus-5-5-high", "remainingFraction": 1.0, "resetTime": "2026-12-02T09:43:39Z"},
                {"modelId": "gemini-2.5-flash", "remainingFraction": 0.9213649, "resetTime": "2026-12-02T07:11:11Z"},
                {"modelId": "gemini-3-flash", "remainingFraction": 0.9213649, "resetTime": "2026-12-02T07:11:11Z"},
                {"modelId": "gemini-4-hydrogen-sonar", "remainingFraction": 0.9213649, "resetTime": "2026-12-02T07:11:11Z"},
                {"modelId": "tab_flash_lite_preview", "remainingFraction": 1.0}
            ]
        });
        let summary = json!({
            "groups": [{
                "displayName": "Claude and GPT models",
                "buckets": [{"bucketId": "3p-5h", "window": "5h", "remainingFraction": 1.0, "resetTime": "2026-12-02T09:43:39Z"}]
            }]
        });
        let w = extract_windows(&quota, Some(&summary));
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].id, "gemini");
        assert_eq!(w[0].label, "Gemini");
        assert_eq!(w[0].percent, 8);
        assert!((w[0].used_percent - 7.9).abs() < 0.01);
        assert!((w[0].remaining_percent - 92.1).abs() < 0.01);
        assert_eq!(w[0].resets_at.as_deref(), Some("2026-12-02T07:11:11Z"));
    }

    #[test]
    fn separates_distinct_gemini_pools_when_present() {
        let quota = json!({
            "buckets": [
                {"modelId": "gemini-4-neon", "remainingFraction": 0.4, "resetTime": "2026-12-02T07:00:00Z"},
                {"modelId": "gemini-3-flash", "remainingFraction": 0.9, "resetTime": "2026-12-02T08:00:00Z"}
            ]
        });
        let w = extract_windows(&quota, None);
        assert_eq!(w.len(), 2);
        assert_eq!(w[0].label, "Gemini 4");
        assert_eq!(w[0].percent, 60);
        assert_eq!(w[1].label, "Gemini Flash");
        assert_eq!(w[1].percent, 10);
    }

    #[test]
    fn http_round_trip_refresh_cache_and_stale_fallback() {
        use crate::testutil::{TestServer, app_do, new_test_router};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let quota_hits = std::sync::Arc::new(AtomicUsize::new(0));
        let fail_upstream = std::sync::Arc::new(AtomicBool::new(false));
        let qh = quota_hits.clone();
        let fu = fail_upstream.clone();
        let srv = TestServer::start(std::sync::Arc::new(move |w: &mut W, req: &mut Req| {
            if fu.load(Ordering::SeqCst) {
                write_json(w, 503, &json!({"error": "upstream unavailable"}));
                return;
            }
            match req.path.as_str() {
                "/token" => {
                    write_json(
                        w,
                        200,
                        &json!({"access_token": "ya29.fresh", "expires_in": 3600}),
                    );
                }
                "/loadCodeAssist" => {
                    write_json(
                        w,
                        200,
                        &json!({
                            "cloudaicompanionProject": "aicode-consumers",
                            "paidTier": {"id": "g1-ultra-tier", "name": "Google AI Ultra"}
                        }),
                    );
                }
                "/retrieveUserQuota" => {
                    qh.fetch_add(1, Ordering::SeqCst);
                    write_json(
                        w,
                        200,
                        &json!({
                            "buckets": [
                                {"modelId": "gemini-4-neon", "remainingFraction": 0.85, "resetTime": "2026-12-02T09:00:00Z"},
                                {"modelId": "gemini-3-flash", "remainingFraction": 0.85, "resetTime": "2026-12-02T09:00:00Z"},
                                {"modelId": "claude-opus-5-5", "remainingFraction": 1.0, "resetTime": "2026-12-02T10:00:00Z"}
                            ]
                        }),
                    );
                }
                "/retrieveUserQuotaSummary" => {
                    write_json(
                        w,
                        200,
                        &json!({"groups": [{"displayName": "Claude and GPT models", "buckets": []}]}),
                    );
                }
                other => write_json(w, 404, &json!({"error": other})),
            }
        }));

        let prev = {
            let mut g = GEMINI_URLS.write().unwrap_or_else(|e| e.into_inner());
            let prev = g.clone();
            *g = GeminiUrls {
                token: format!("{}/token", srv.url),
                load_code_assist: format!("{}/loadCodeAssist", srv.url),
                retrieve_quota: format!("{}/retrieveUserQuota", srv.url),
                retrieve_summary: format!("{}/retrieveUserQuotaSummary", srv.url),
            };
            prev
        };
        struct Reset(GeminiUrls);
        impl Drop for Reset {
            fn drop(&mut self) {
                *GEMINI_URLS.write().unwrap_or_else(|e| e.into_inner()) = self.0.clone();
            }
        }
        let _guard = Reset(prev);

        let r = new_test_router();
        // Before any login: connected = false
        let (code, body) = app_do(&r, "GET", "/api/gemini/usage", "", &[]);
        assert_eq!(code, 200, "{body}");
        assert_eq!(body["connected"], false);

        // Save an expired token so the router exercises OAuth refresh
        let tok = json!({
            "token": {
                "access_token": "ya29.old",
                "refresh_token": "1//refresh-test",
                "expiry": "2020-01-01T00:00:00Z"
            },
            "email": "deyao@example.com"
        })
        .to_string();
        let (code, body) = app_do(
            &r,
            "POST",
            "/api/gemini/login",
            &json!({
                "token": tok,
                "clientId": "test-client-id",
                "clientSecret": "test-client-secret"
            })
            .to_string(),
            &[],
        );
        assert_eq!(code, 200, "{body}");
        assert_eq!(body["email"], "deyao@example.com");

        // First fetch refreshes token + reads quota
        let (code, body) = app_do(&r, "GET", "/api/gemini/usage", "", &[]);
        assert_eq!(code, 200, "{body}");
        assert_eq!(body["connected"], true);
        assert_eq!(body["email"], "deyao@example.com");
        assert_eq!(body["tier"], "Google AI Ultra");
        assert_eq!(body["windows"].as_array().map(Vec::len), Some(1));
        assert_eq!(body["windows"][0]["percent"], 15);
        assert_eq!(quota_hits.load(Ordering::SeqCst), 1);

        // Second fetch without refresh=1 hits cache
        let (code, _) = app_do(&r, "GET", "/api/gemini/usage", "", &[]);
        assert_eq!(code, 200);
        assert_eq!(quota_hits.load(Ordering::SeqCst), 1);

        // Upstream error on ?refresh=1 returns stale last-good reading
        fail_upstream.store(true, Ordering::SeqCst);
        let (code, body) = app_do(&r, "GET", "/api/gemini/usage?refresh=1", "", &[]);
        assert_eq!(code, 200, "{body}");
        assert_eq!(body["stale"], true);
        assert_eq!(body["windows"][0]["percent"], 15);
        assert!(!body["error"].as_str().unwrap_or("").is_empty());
    }
}
