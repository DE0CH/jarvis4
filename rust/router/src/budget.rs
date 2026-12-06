//! The budget cap (AWS + fabric, one pool). Every tick the router lists everything accruing in Jarvis 4's AWS account
//! (running EC2 instances, fabric hosts, EBS volumes, snapshots, public IPv4 addresses, S3 image bucket), adds rate ×
//! elapsed to a month-to-date total kept in the router's state (bounded by MAX_DELTA_H per gap), and uses Cost
//! Explorer's billed figure as a floor under the estimate. BUDGET_WARN_USD → one DM; BUDGET_USD (0 = off) → pause
//! every running session and DM, and keep pausing anything started while the month stays over the cap. Raising a line
//! above the month's spend so far re-arms it.

use crate::awsbudget::{AwsBilled, AwsCoster};
use crate::router::Router;
use anyhow::Result;
use jarvis_go::GoTime;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

pub const HOURS_PER_MONTH: f64 = 730.0;
/// the longest gap one sample may bill for
pub const MAX_DELTA_H: f64 = 6.0;
pub const BUDGET_TICK: Duration = Duration::from_secs(120);

// ---- the accumulator (pure) ----------------------------------------------------------------------------------

fn is_zero_f(n: &f64) -> bool {
    *n == 0.0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct BudgetState {
    /// UTC "YYYY-MM"
    pub month: String,
    #[serde(rename = "spentUsd")]
    pub spent_usd: f64,
    #[serde(rename = "lastSampleAt", skip_serializing_if = "Option::is_none")]
    pub last_sample_at: Option<GoTime>,
    pub warned: bool,
    pub capped: bool,
    #[serde(rename = "cappedAt", skip_serializing_if = "Option::is_none")]
    pub capped_at: Option<GoTime>,
    #[serde(rename = "ratePerHour")]
    pub rate_per_hour: f64,
    /// the AWS estimate (awsbudget.rs); aws_billed_usd is Cost Explorer's last figure for the month, which the pool
    /// counts when it is above the estimate
    #[serde(rename = "awsUsd", skip_serializing_if = "is_zero_f")]
    pub aws_usd: f64,
    #[serde(rename = "awsBilledUsd", skip_serializing_if = "is_zero_f")]
    pub aws_billed_usd: f64,
    #[serde(rename = "awsBilledAt", skip_serializing_if = "Option::is_none")]
    pub aws_billed_at: Option<GoTime>,
    /// the fabric's part of aws_usd (awsbudget.rs AWS_FABRIC_REGION)
    #[serde(rename = "fabricUsd", skip_serializing_if = "is_zero_f")]
    pub fabric_usd: f64,
}

impl BudgetState {
    /// the month's spend against the cap: the larger of the estimate and Cost Explorer's billed figure
    /// (preserving any earlier spent_usd already recorded this month)
    pub fn pool(&self) -> f64 {
        self.spent_usd + f64::max(0.0, self.aws_billed_usd - self.aws_usd)
    }

    pub fn aws_part(&self) -> f64 {
        f64::max(self.aws_usd, self.aws_billed_usd)
    }
}

/// one tick's rates (USD an hour) and, when Cost Explorer was read, its figure
#[derive(Debug, Clone, Default)]
pub struct SpendSample {
    pub aws_rate: f64,
    /// the fabric's part of aws_rate
    pub fabric_rate: f64,
    pub billed: Option<AwsBilled>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct BudgetActions {
    pub enforce: bool,
    pub cap_dm: bool,
    pub warn_dm: bool,
}

/// fold one sample in. enforce: the month is over the cap (every tick); cap_dm: first crossing of the cap this month;
/// warn_dm: first crossing of the warn line (none once capped, or in the same tick)
pub fn apply_sample(
    prev: Option<&BudgetState>,
    now: GoTime,
    smp: &SpendSample,
    cap: f64,
    warn: f64,
) -> (BudgetState, BudgetActions, f64) {
    let month = now.utc().rfc3339()[..7].to_string();
    let mut s = match prev {
        Some(p) if p.month == month => p.clone(),
        _ => BudgetState {
            month: month.clone(),
            ..Default::default()
        },
    };
    let mut delta_h = 0.0;
    if let Some(last) = &s.last_sample_at {
        delta_h = now.sub(last).as_seconds_f64() / 3600.0;
        if delta_h.is_nan() || delta_h <= 0.0 {
            delta_h = 0.0;
        }
        delta_h = delta_h.min(MAX_DELTA_H);
    }
    let t = now.utc();
    s.spent_usd += smp.aws_rate * delta_h;
    s.aws_usd += smp.aws_rate * delta_h;
    s.fabric_usd += smp.fabric_rate * delta_h;
    s.last_sample_at = Some(t);
    s.rate_per_hour = smp.aws_rate;
    if let Some(b) = &smp.billed
        && b.month == month
    {
        s.aws_billed_usd = b.usd;
        s.aws_billed_at = Some(b.at);
    }
    let spent = s.pool();
    // a line raised above this month's spend re-arms its DM
    if s.capped && !(cap > 0.0 && spent >= cap) {
        s.capped = false;
        s.capped_at = None;
    }
    if s.warned && !s.capped && !(warn > 0.0 && spent >= warn) {
        s.warned = false;
    }
    let mut a = BudgetActions::default();
    if cap > 0.0 && spent >= cap {
        a.enforce = true;
        if !s.capped {
            a.cap_dm = true;
            s.capped = true;
            s.capped_at = Some(t);
        }
        s.warned = true;
    } else if warn > 0.0 && spent >= warn && !s.warned {
        a.warn_dm = true;
        s.warned = true;
    }
    (s, a, delta_h)
}

/// BUDGET_USD (default 50, 0 = off) and BUDGET_WARN_USD (default 45, or 80% of a cap set without one)
pub fn budget_thresholds(getenv: impl Fn(&str) -> String) -> (f64, f64) {
    let cap_str = getenv("BUDGET_USD");
    let warn_str = getenv("BUDGET_WARN_USD");
    let cap = cap_str.parse::<f64>().unwrap_or(50.0);
    let warn = match warn_str.parse::<f64>() {
        Ok(v) => v,
        Err(_) if !cap_str.is_empty() => (cap * 0.8 * 100.0).round() / 100.0,
        Err(_) => 45.0,
    };
    (cap, warn)
}

// ---- the tick ------------------------------------------------------------------------------------------------

/// the last tick's figures. Only the replica that leads ticks, so it also writes them to router_docs and /api/state
/// reads them from there, whichever replica answers; this copy is what a router without a database shows
static BUDGET_VIEW: LazyLock<Mutex<Value>> = LazyLock::new(|| Mutex::new(Value::Null));

pub const BUDGET_VIEW_DOC: &str = "budget-view.json";

pub fn usd(n: f64) -> String {
    format!("USD {n:.2}")
}

type PauseFn = fn(&Arc<Router>, &str) -> Result<()>;
type DmFn = fn(&Arc<Router>, &str);

/// the effects, swappable in tests
pub static BUDGET_PAUSE: Mutex<Option<PauseFn>> = Mutex::new(None);
pub static BUDGET_DM: Mutex<Option<DmFn>> = Mutex::new(None);

pub fn budget_pause(r: &Arc<Router>, sid: &str) -> Result<()> {
    match BUDGET_PAUSE.lock().ok().and_then(|g| *g) {
        Some(f) => f(r, sid),
        None => r.pause(sid),
    }
}

pub fn budget_dm(r: &Arc<Router>, text: &str) {
    match BUDGET_DM.lock().ok().and_then(|g| *g) {
        Some(f) => f(r, text),
        None => r.dm(text),
    }
}

impl Router {
    fn save_budget_view(&self) {
        let b = BUDGET_VIEW.lock().map(|g| g.clone()).unwrap_or(Value::Null);
        let doc = jarvis_go::marshal(&json!({"budget": b}));
        if let Err(e) = self.st.write_doc(BUDGET_VIEW_DOC, doc.as_bytes())
            && self.st.db().is_some()
        {
            crate::logf!("[budget] saving the view: {e:#}");
        }
    }

    /// the leader's figures (budget), else this replica's own
    pub fn load_budget_view(&self) -> Value {
        if let Some(b) = self.st.read_doc(BUDGET_VIEW_DOC)
            && let Ok(v) = serde_json::from_slice::<Value>(&b)
        {
            return v["budget"].clone();
        }
        BUDGET_VIEW.lock().map(|g| g.clone()).unwrap_or(Value::Null)
    }

    /// one sample (aws None: no AWS key) → what it did, for tests
    pub fn budget_tick(
        self: &Arc<Self>,
        aws: Option<&dyn AwsCoster>,
        now: GoTime,
        cap: f64,
        warn: f64,
    ) -> Result<(BudgetActions, Vec<String>)> {
        if cap <= 0.0 {
            if let Ok(mut g) = BUDGET_VIEW.lock() {
                *g = Value::Null;
            }
            self.save_budget_view();
            return Ok((BudgetActions::default(), vec![]));
        }
        let prev = self.st.do_(|d| d.budget.clone());
        let ap = crate::awsbudget::read_aws(aws, prev.as_ref(), now);
        let smp = SpendSample {
            aws_rate: ap.as_ref().map_or(0.0, |a| a.burn.rate_per_hour),
            fabric_rate: ap.as_ref().map_or(0.0, |a| a.burn.fabric_rate_per_hour),
            billed: ap.as_ref().and_then(|a| a.billed.clone()),
        };
        let (state, act) = self.st.do_(|d| {
            let (state, act, _) = apply_sample(d.budget.as_ref(), now, &smp, cap, warn);
            d.budget = Some(state.clone());
            (state, act)
        });
        let (spent, rate) = (state.pool(), smp.aws_rate);
        let mut running = 0i64;
        let mut aws_part = Value::Null;
        if let Some(ap) = &ap {
            aws_part = Value::Object(ap.view(self, &state));
            running = ap.burn.running;
        }
        if let Ok(mut g) = BUDGET_VIEW.lock() {
            *g = json!({"month": state.month, "spentUsd": spent, "capUsd": cap, "warnUsd": warn,
                "warned": state.warned, "capped": state.capped, "cappedAt": state.capped_at, "ratePerHour": rate,
                "perMonth": rate * HOURS_PER_MONTH, "running": running, "sampledAt": state.last_sample_at,
                "aws": aws_part});
        }
        self.save_budget_view();
        let mut up: Vec<String> = vec![];
        if let Some(ap) = &ap {
            up.extend(
                ap.inv
                    .instances
                    .iter()
                    // the fabric's hosts are hermit's: they go when their sandboxes do (the fabric's sessions, below)
                    .filter(|i| {
                        (i.state == "running" || i.state == "pending")
                            && i.region != crate::awsbudget::AWS_FABRIC_REGION
                    })
                    .map(|i| i.id.clone()),
            );
        }
        // the fabric's sessions: their machines are hermit's sandboxes
        self.st.read(|d| {
            up.extend(
                d.sessions
                    .values()
                    .filter(|s| {
                        s.fabric.is_some()
                            && !s.machine_id.is_empty()
                            && (s.state == "started" || s.state == "frozen")
                    })
                    .map(|s| s.machine_id.clone()),
            );
        });
        let mut paused = vec![];
        if act.enforce {
            let mut unknown = vec![];
            for id in &up {
                let found = self.st.do_(|d| {
                    let s = d
                        .machines
                        .get(id)
                        .and_then(|sid| d.sessions.get(sid))
                        .filter(|s| s.machine_id == *id)?;
                    let name = [&s.label, &s.title, &s.id]
                        .into_iter()
                        .find(|x| !x.is_empty())
                        .cloned()
                        .unwrap_or_default();
                    Some((s.id.clone(), name))
                });
                let Some((sid, name)) = found else {
                    unknown.push(id.clone());
                    continue;
                };
                // a session another action holds (starting, being destroyed…) is skipped; the next tick tries again
                if let Err(e) = budget_pause(self, &sid) {
                    crate::logf!("[budget] pause {sid}: {e:#}");
                    continue;
                }
                crate::logf!("[budget] paused {sid} ({id}): month over the cap");
                paused.push(name);
            }
            if act.cap_dm || !paused.is_empty() {
                let mut msg = format!(
                    "Budget cap (Jarvis 4, AWS): an estimated {} of {} spent in {}. ",
                    usd(spent),
                    usd(cap),
                    state.month
                );
                if paused.is_empty() {
                    msg.push_str("No running sessions to pause. ");
                } else {
                    msg.push_str(&format!(
                        "Paused {} running session(s): {}. They resume from the app. ",
                        paused.len(),
                        paused.join(", ")
                    ));
                }
                if !unknown.is_empty() {
                    msg.push_str(&format!(
                        "{} instance(s) on AWS that are no session of the router's are still running ({}); the router can't stop them. ",
                        unknown.len(),
                        unknown.join(", ")
                    ));
                }
                msg.push_str(&format!(
                    "Anything started before the month ends is paused again. The burn rate was {} a month.",
                    usd(rate * HOURS_PER_MONTH)
                ));
                budget_dm(self, &msg);
            }
        } else if act.warn_dm {
            budget_dm(
                self,
                &format!(
                    "Spend (Jarvis 4, AWS): an estimated {} of {} in {} ({}%), {running} session machine(s) running at {} a month. At {} running sessions are paused.",
                    usd(spent),
                    usd(cap),
                    state.month,
                    (spent / cap * 100.0) as i64,
                    usd(rate * HOURS_PER_MONTH),
                    usd(cap)
                ),
            );
        }
        Ok((act, paused))
    }

    pub fn budget_loop(self: &Arc<Self>) {
        let aws = crate::awsbudget::aws_coster_from_env();
        if aws.is_none() {
            crate::logf!("[budget] AWS_READ_ACCESS_KEY_ID unset: no AWS budget tracking");
            return;
        }
        let (cap, warn) = budget_thresholds(|k| std::env::var(k).unwrap_or_default());
        loop {
            crate::leaderlease::await_lead();
            if let Err(e) = self.budget_tick(aws.as_deref(), GoTime::now(), cap, warn) {
                crate::logf!("[budget] {e:#}");
            }
            std::thread::sleep(BUDGET_TICK);
        }
    }
}

/// /api/state's budget (features.rs state hooks): budget null until the first sample, or with the cap off
pub fn budget_state_hook(r: &Arc<Router>, out: &mut Map<String, Value>) {
    out.insert("budget".into(), r.load_budget_view());
}
