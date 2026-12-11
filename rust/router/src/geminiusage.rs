//! Google AI Ultra / Antigravity Gemini usage tracking (`GET /api/gemini/usage`, `POST /m/api/gemini/login`).
//!
//! Aviary and Antigravity sessions restore `ANTIGRAVITY_TOKEN` on boot and push it (plus any rotation) to the router
//! over machine-signed `POST /m/api/gemini/login`. The router keeps it sealed in Postgres (`gemini-login.json`),
//! refreshes the Google OAuth access token when near expiry, and queries Cloud Code's quota endpoints on demand for
//! Jarvis 4 Settings (cached for 2 minutes, with stale fallback on transient errors).
//!
//! The same Settings card shows the **Gemini API credit balance** (the Google AI Pro/Ultra monthly API credits and any
//! other promotional credits on the billing account). Google exposes no public API for those: the Cloud console's
//! credits page answers a private GraphQL query (`ListCreditsDetail`) authenticated by the signed-in account's
//! `SAPISID` cookie. A session that has signed in to AI Studio/Cloud pushes that cookie set once over
//! machine-signed `POST /m/api/gemini/web-login` (sealed in Postgres as `gemini-web.json`), and the router replays
//! the query with a fresh `SAPISIDHASH` (cached for 5 minutes, best-effort: a credit failure never fails the quota).

use crate::http::Registrar;
use crate::router::Router;
use crate::state::State;
use anyhow::{Result, anyhow, bail};
use jarvis_go::GoTime;
use jarvis_nethttp::{Req, W, write_json};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha1::{Digest, Sha1};
use std::collections::BTreeMap;
use std::sync::{LazyLock, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const DOC_NAME: &str = "gemini-login.json";
pub const WEB_DOC_NAME: &str = "gemini-web.json";
pub const CACHE_TTL: Duration = Duration::from_secs(120);
pub const CREDITS_CACHE_TTL: Duration = Duration::from_secs(300);
pub const REFRESH_MARGIN_MS: i64 = 5 * 60 * 1000;

const AGY_USER_AGENT: &str = "antigravity/1.5.20 linux/amd64";

/// The Cloud console's persisted `ListCreditsDetail` query. The console sends the operation signature instead of the
/// document text; re-capture it from the billing credits page if Google rotates it.
const CREDITS_QUERY_SIGNATURE: &str = "2/PydlIw7s18h/dddSmzGlmxPZVxi71ZcnKjkR278Ovtw=";
const CREDITS_ORIGIN: &str = "https://console.cloud.google.com";

#[derive(Debug, Clone)]
pub struct GeminiUrls {
    pub token: String,
    pub load_code_assist: String,
    pub retrieve_quota: String,
    pub retrieve_summary: String,
    /// Cloud console private `ListCreditsDetail` endpoint (tests point it at a local mock).
    pub credits: String,
}

pub static GEMINI_URLS: LazyLock<RwLock<GeminiUrls>> = LazyLock::new(|| {
    RwLock::new(GeminiUrls {
        token: "https://oauth2.googleapis.com/token".into(),
        load_code_assist: "https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist".into(),
        retrieve_quota: "https://daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuota"
            .into(),
        retrieve_summary: "https://cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary"
            .into(),
        credits: "https://cloudconsole-pa.clients6.google.com/v3/entityServices/BillingpricefactorsEntityService/schemas/BILLINGPRICEFACTORS_GRAPHQL:batchGraphql?key=AIzaSyCI-zsRP85UVOi0DjtiCwWBwQ1djDy741g".into(),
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

/// One promotional credit grant on the billing account (Cloud console "Credits" row).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CreditGrant {
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub display_name: String,
    pub remaining: f64,
    pub original: f64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub currency: String,
    pub percent_remaining: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub start: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub end: String,
    /// `available`, `future`, `expired` or `used` (the console's own status column).
    pub state: String,
}

/// The Gemini API credit balance shown beside the quota windows. Best-effort: `connected` is false until a session
/// has pushed the account's Google web session, and `error` reports why a refresh failed while `grants` stays at the
/// last good reading.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CreditsSummary {
    pub connected: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub email: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub billing_account: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub currency: String,
    /// Remaining value of credits still spendable today (the headline number).
    pub usable: f64,
    /// Remaining value of every grant returned, spendable or not.
    pub remaining: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<CreditGrant>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fetched_at: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stale: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

/// The Google web session a signed-in session pushes so the router can read credits (no OAuth API exists for them).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct GeminiWebLogin {
    pub email: String,
    /// The `SAPISID` cookie on `.google.com`: the credits query's `SAPISIDHASH` is signed from it.
    pub sapisid: String,
    /// Every `.google.com` cookie as a `Cookie` header (`name=value; …`). The full set is required: with only
    /// SID/HSID/SSID/APISID/SAPISID the query answers 200 with an empty credits list.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cookies: String,
    /// Google account index in the browser profile (`x-goog-authuser`, normally `0`).
    pub auth_user: String,
    /// `billingAccounts/<id>`: the Cloud billing account whose credits are shown.
    pub billing_account: String,
    #[serde(rename = "updatedAt")]
    pub updated_at: GoTime,
    pub source: String,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credits: Option<CreditsSummary>,
}

#[derive(Debug, Default)]
struct Inner {
    doc: Option<GeminiLogin>,
    cached: Option<(Instant, UsageResponse)>,
}

#[derive(Debug, Default)]
pub struct GeminiUsage {
    mu: Mutex<Inner>,
    /// The pushed Google web session (the DB copy is the durable one; this keeps it alive on a test router).
    web: Mutex<Option<GeminiWebLogin>>,
    /// Last good credit reading and when it was fetched (separate TTL from quota).
    credits: Mutex<Option<(Instant, CreditsSummary)>>,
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

fn load_web_sealed(st: &State) -> Option<GeminiWebLogin> {
    st.db()?;
    match st.read_sealed(WEB_DOC_NAME) {
        Ok(Some(b)) => jarvis_go::unmarshal::<GeminiWebLogin>(&b).ok(),
        Ok(None) => None,
        Err(e) => {
            crate::logf!("[gemini-usage] read_sealed {WEB_DOC_NAME}: {e:#}");
            None
        }
    }
}

fn save_web_sealed(st: &State, doc: &GeminiWebLogin) -> Result<()> {
    if st.db().is_none() {
        return Ok(());
    }
    let body = jarvis_go::fmt::marshal_indent1(doc);
    st.write_sealed(WEB_DOC_NAME, body.as_bytes())
}

/// A Google amount (`{units, nanos}`) as a float, or `null` as zero.
fn money(v: Option<&Value>) -> f64 {
    let Some(v) = v else { return 0.0 };
    if let Some(n) = v.as_f64() {
        return n;
    }
    let units: f64 = v
        .get("units")
        .and_then(|u| {
            u.as_str()
                .and_then(|s| s.parse().ok())
                .or_else(|| u.as_f64())
        })
        .unwrap_or(0.0);
    let nanos: f64 = v.get("nanos").and_then(Value::as_f64).unwrap_or(0.0);
    units + nanos / 1e9
}

fn money_currency(v: Option<&Value>) -> String {
    v.and_then(|v| v.get("currencyCode"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

/// The console's credits-table status column: spending first, then the grant's window.
fn credit_state(remaining: f64, start: &str, end: &str, now_ms: i64) -> &'static str {
    if remaining <= 0.0 {
        return "used";
    }
    if !start.is_empty() && parse_rfc3339_ms(start) > now_ms {
        return "future";
    }
    if !end.is_empty() && parse_rfc3339_ms(end) < now_ms {
        return "expired";
    }
    "available"
}

fn to_credit(raw: &Value, now_ms: i64) -> Option<CreditGrant> {
    let name = raw.get("name").and_then(Value::as_str).unwrap_or("");
    if name.is_empty() {
        return None;
    }
    let remaining_amt = raw.get("remainingAmount");
    let original = money(raw.get("value"));
    let remaining = money(remaining_amt);
    let start = raw
        .get("startTime")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let end = raw
        .get("endTime")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let currency = {
        let c = money_currency(remaining_amt);
        if c.is_empty() {
            money_currency(raw.get("value"))
        } else {
            c
        }
    };
    let display_name = raw
        .get("displayName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(name)
        .to_string();
    Some(CreditGrant {
        id: name.rsplit('/').next().unwrap_or(name).to_string(),
        display_name,
        remaining,
        original,
        currency,
        percent_remaining: if original > 0.0 {
            ((remaining / original) * 100.0).round() as i64
        } else {
            0
        },
        state: credit_state(remaining, &start, &end, now_ms).to_string(),
        start,
        end,
    })
}

/// Parses a `ListCreditsDetail` batch response (`[{results:[{data:{creditsQuery:{listCredits:{data:[…]}}}}]}]`).
pub fn parse_credits(v: &Value, now_ms: i64) -> Vec<CreditGrant> {
    let rows = v
        .get(0)
        .and_then(|e| e.get("results"))
        .and_then(|r| r.get(0))
        .and_then(|e| e.get("data"))
        .and_then(|d| d.get("creditsQuery"))
        .and_then(|c| c.get("listCredits"))
        .and_then(|l| l.get("data"))
        .and_then(Value::as_array);
    let Some(rows) = rows else { return Vec::new() };
    rows.iter().filter_map(|r| to_credit(r, now_ms)).collect()
}

fn summarize(grants: Vec<CreditGrant>, web: &GeminiWebLogin) -> CreditsSummary {
    let mut currency = String::new();
    let mut usable = 0.0;
    let mut remaining = 0.0;
    for g in &grants {
        if g.state == "available" {
            usable += g.remaining;
        }
        remaining += g.remaining;
        if currency.is_empty() && !g.currency.is_empty() {
            currency = g.currency.clone();
        }
    }
    CreditsSummary {
        connected: true,
        email: web.email.clone(),
        billing_account: web.billing_account.clone(),
        currency,
        usable: (usable * 100.0).round() / 100.0,
        remaining: (remaining * 100.0).round() / 100.0,
        grants,
        fetched_at: GoTime::now().rfc3339(),
        stale: false,
        error: String::new(),
    }
}

fn hex_bytes(b: impl AsRef<[u8]>) -> String {
    b.as_ref().iter().map(|x| format!("{x:02x}")).collect()
}

/// `SAPISIDHASH <ts>_<sha1(ts + " " + SAPISID + " " + origin)>`, the signature the Cloud console's own page sends.
fn sapisid_hash(sapisid: &str, now_s: i64) -> String {
    let mut h = Sha1::new();
    h.update(format!("{now_s} {sapisid} {CREDITS_ORIGIN}").as_bytes());
    format!("SAPISIDHASH {now_s}_{}", hex_bytes(h.finalize()))
}

fn fetch_credits(url: &str, web: &GeminiWebLogin) -> Result<Vec<CreditGrant>> {
    let now_s = now_ms() / 1000;
    let cookie = if web.cookies.trim().is_empty() {
        format!("SAPISID={}", web.sapisid)
    } else {
        web.cookies.clone()
    };
    let body = json!({
        "querySignature": CREDITS_QUERY_SIGNATURE,
        "operationName": "ListCreditsDetail",
        "variables": {"name": &web.billing_account},
    });
    let r = GEMINI_HTTP
        .post(url)
        .header("Cookie", cookie)
        .header("Authorization", sapisid_hash(&web.sapisid, now_s))
        .header(
            "x-goog-authuser",
            if web.auth_user.is_empty() {
                "0"
            } else {
                web.auth_user.as_str()
            },
        )
        .header("Origin", CREDITS_ORIGIN)
        .header("Referer", format!("{CREDITS_ORIGIN}/billing"))
        .json(&body)
        .send()
        .map_err(|e| anyhow!("credits request: {e}"))?;
    let status = r.status();
    let text = r.text().unwrap_or_default();
    if !status.is_success() {
        bail!(
            "credits API answered HTTP {}: {}",
            status.as_u16(),
            text.chars().take(200).collect::<String>()
        );
    }
    let v: Value = serde_json::from_str(&text).map_err(|e| anyhow!("credits JSON: {e}"))?;
    Ok(parse_credits(&v, now_ms()))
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
    /// Stores the Google web session a signed-in session pushes (cookies + billing account) for the credits query.
    /// Returns whether it replaced a different set.
    pub fn accept_web_login(&self, st: &State, incoming: GeminiWebLogin) -> Result<(bool, String)> {
        if incoming.sapisid.trim().is_empty() {
            bail!("web login has no SAPISID cookie");
        }
        if incoming.cookies.trim().is_empty() {
            bail!("web login needs the full .google.com Cookie header ('cookies')");
        }
        if !incoming.billing_account.starts_with("billingAccounts/") {
            bail!("web login needs a billingAccount (billingAccounts/<id>)");
        }
        let mut next = incoming;
        next.sapisid = next.sapisid.trim().to_string();
        next.billing_account = next.billing_account.trim().to_string();
        next.updated_at = GoTime::now();
        let cur = load_web_sealed(st);
        let changed = cur.as_ref() != Some(&next);
        if changed {
            save_web_sealed(st, &next)?;
            *self.credits.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
        *self.web.lock().unwrap_or_else(|e| e.into_inner()) = Some(next.clone());
        Ok((changed, next.email))
    }

    /// Best-effort credit balance (cached for [`CREDITS_CACHE_TTL`] unless `force`). Never fails: an error is
    /// reported in the summary while the last good reading (marked stale) is kept.
    pub fn credits(&self, st: &State, force: bool) -> CreditsSummary {
        let mut cache = self.credits.lock().unwrap_or_else(|e| e.into_inner());
        if !force
            && let Some((at, r)) = cache.as_ref()
            && at.elapsed() < CREDITS_CACHE_TTL
        {
            return r.clone();
        }
        let web = self
            .web
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .or_else(|| load_web_sealed(st));
        let Some(web) = web else {
            let stale = cache.as_ref().map(|(_, r)| r.clone());
            return stale
                .map(|mut r| {
                    r.stale = true;
                    r
                })
                .unwrap_or_default();
        };
        match fetch_credits(&urls().credits, &web) {
            Ok(grants) => {
                let sum = summarize(grants, &web);
                *cache = Some((Instant::now(), sum.clone()));
                sum
            }
            Err(e) => {
                let mut sum = cache
                    .as_ref()
                    .map(|(_, r)| r.clone())
                    .unwrap_or(CreditsSummary {
                        connected: true,
                        email: web.email.clone(),
                        billing_account: web.billing_account.clone(),
                        ..Default::default()
                    });
                sum.stale = true;
                sum.error = crate::util::err_text(&e);
                sum
            }
        }
    }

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

    /// Returns current Gemini quota usage plus the API credit balance.
    pub fn usage(&self, st: &State, force: bool) -> Result<UsageResponse> {
        let mut resp = self.usage_quota(st, force)?;
        resp.credits = Some(self.credits(st, force));
        Ok(resp)
    }

    /// Quota only (cached for [`CACHE_TTL`] unless `force` is true).
    fn usage_quota(&self, st: &State, force: bool) -> Result<UsageResponse> {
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
                credits: None,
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
            credits: None,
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

fn handle_web_push(r: &Router, w: &mut W, body: &[u8], source: &str) {
    let mut web: GeminiWebLogin = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            write_json(w, 400, &json!({"error": format!("invalid JSON: {e}")}));
            return;
        }
    };
    web.source = source.to_string();
    match r.gemini.accept_web_login(&r.st, web) {
        Ok((updated, email)) => {
            if updated {
                crate::logf!("[gemini-usage] stored Gemini web session for {email} from {source}");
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

    // Machine route: a session that has signed in to AI Studio / Cloud console pushes the Google web session the
    // credits query is signed from. Registered before sessionapi.rs's `/m/api/` catch-all.
    reg.m(
        "POST /m/api/gemini/web-login",
        |r, w, _req, machine, body| {
            let sid = match r.machine_session(machine) {
                Ok(s) => s,
                Err(e) => {
                    write_json(w, 403, &json!({"error": format!("{e:#}")}));
                    return;
                }
            };
            // Any of Deyao's own sessions may push it (unlike the Ultra OAuth token, the cookie set is not the account's
            // only credential); the last push wins.
            handle_web_push(r, w, body, &format!("session:{sid}"));
        },
    );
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
                "/credits" => {
                    write_json(
                        w,
                        200,
                        &json!([{
                            "results": [{
                                "data": {"creditsQuery": {"listCredits": {"data": [
                                    {
                                        "name": "billingAccounts/013A24-3BB7DA-CCD478/credits/ultra-2026-12",
                                        "displayName": "Google AI Ultra monthly API credit",
                                        "value": {"units": "40", "nanos": 0, "currencyCode": "GBP"},
                                        "remainingAmount": {"units": "31", "nanos": 500000000, "currencyCode": "GBP"},
                                        "startTime": "2026-12-01T00:00:00Z",
                                        "endTime": "2027-12-01T00:00:00Z"
                                    },
                                    {
                                        "name": "billingAccounts/013A24-3BB7DA-CCD478/credits/trial",
                                        "displayName": "Trial credit",
                                        "value": {"units": "100", "nanos": 0, "currencyCode": "GBP"},
                                        "remainingAmount": {"units": "0", "nanos": 0, "currencyCode": "GBP"},
                                        "startTime": "2026-01-01T00:00:00Z",
                                        "endTime": "2026-06-01T00:00:00Z"
                                    }
                                ]}}}
                            }]
                        }]),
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
                credits: format!("{}/credits", srv.url),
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

        // No web session yet: the credits block is present but not connected
        let (code, body) = app_do(&r, "GET", "/api/gemini/usage", "", &[]);
        assert_eq!(code, 200, "{body}");
        assert_eq!(body["credits"]["connected"], false);

        // A pushed web session makes the credits query answer
        let web = GeminiWebLogin {
            email: "deyao@example.com".into(),
            sapisid: "test-sapisid".into(),
            cookies: "SAPISID=test-sapisid; SID=test-sid".into(),
            auth_user: "0".into(),
            billing_account: "billingAccounts/013A24-3BB7DA-CCD478".into(),
            ..Default::default()
        };
        r.gemini
            .accept_web_login(&r.st, web)
            .expect("accept web login");
        let (code, body) = app_do(&r, "GET", "/api/gemini/usage?refresh=1", "", &[]);
        assert_eq!(code, 200, "{body}");
        assert_eq!(body["credits"]["connected"], true);
        assert_eq!(body["credits"]["currency"], "GBP");
        assert_eq!(body["credits"]["usable"], 31.5);
        assert_eq!(body["credits"]["grants"].as_array().map(Vec::len), Some(2));
        assert_eq!(body["credits"]["grants"][0]["state"], "available");
        assert_eq!(body["credits"]["grants"][1]["state"], "used");

        // Upstream error on ?refresh=1 returns stale last-good reading
        fail_upstream.store(true, Ordering::SeqCst);
        let (code, body) = app_do(&r, "GET", "/api/gemini/usage?refresh=1", "", &[]);
        assert_eq!(code, 200, "{body}");
        assert_eq!(body["stale"], true);
        assert_eq!(body["windows"][0]["percent"], 15);
        assert!(!body["error"].as_str().unwrap_or("").is_empty());
    }
}
