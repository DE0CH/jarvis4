//! The time machine (docs/PLAN-fabric.md, "Next: freeze and the time machine"): a fabric session waits frozen. The
//! machine asks with `time-machine <duration>` (POST /m/api/time-machine {seconds}); the router has the fabric hermit
//! freeze its sandbox until then (hermit pauses it in place; the repacking may later evict it to S3) and the session
//! becomes `frozen`, its machine kept. It comes back at the first of:
//!
//!   - the time: hermit thaws it itself at `until`, and the router sees it running again (frozen_loop);
//!   - anything that would resume a paused session: a delivery (a message, wakeup, cron, watch, an Inbox decision's
//!     outcome), the chat wanting a turn or an answer (hermit-jarvis resumes it), the app's Resume. Resume thaws a
//!     frozen session (thaw), so each of these needs nothing of its own;
//!   - an optional GitHub Actions CI condition (`github: {repo, runId | sha}`): `frozen_tick` polls GitHub every 30 s
//!     with `GITHUB_READ_TOKEN` and thaws immediately on run completion or fail-fast on the first failing run for `sha`.
//!
//! The machine's command waits through it all (it is frozen with the sandbox) and then reads why it came back
//! (GET /m/api/time-machine). Wakeups and crons stay as they are; the time machine is one more way to wait.
//! (timemachine.rs, ported with its later fixes: 4c8b49a0, 0e549d2e.)

use crate::http::Registrar;
use crate::router::Router;
use anyhow::{Result, anyhow};
use jarvis_go::GoTime;
use jarvis_nethttp::write_json;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, RwLock};
use std::time::{Duration, Instant};

/// Optional GitHub CI condition that wakes a frozen session before its timer expires: either a specific workflow run
/// ID (`runId`) or all workflow runs for a commit SHA (`sha`, waking fail-fast on the first failure or once all settle).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GithubWait {
    /// "OWNER/REPO" (validated with `repos::parse_github_repo`).
    pub repo: String,
    #[serde(rename = "runId", skip_serializing_if = "Option::is_none")]
    pub run_id: Option<u64>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub sha: String,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// a frozen session's wait, and what ended its last one
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TimeMachine {
    pub since: GoTime,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub until: Option<GoTime>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub github: Option<GithubWait>,
    /// what brought it back ("the time", "a message", …); "" while frozen
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub why: String,
    /// when it was running again (the command's answer)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub back: Option<GoTime>,
    /// live thaw phase reported by hermit while waking ("starting", "host", "creating", "supervisor", …); "" when idle
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub phase: String,
    /// when the current thaw began; cleared once back or on failure
    #[serde(
        rename = "wakingSince",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub waking_since: Option<GoTime>,
    /// true once `frozen_tick` has observed hermit report `frozen` or `starting`, so an in-flight async freeze
    /// (while hermit still reports `ready`) is not mistaken for a thaw
    #[serde(rename = "confirmedFrozen", default, skip_serializing_if = "is_false")]
    pub confirmed_frozen: bool,
}

pub const TIME_MACHINE_MAX: Duration = Duration::from_secs(30 * 24 * 3600);
/// a thaw may wait for a host and a restore from S3
pub const THAW_WAIT_MAX: Duration = Duration::from_secs(20 * 60);
pub const FROZEN_TICK_EVERY: Duration = Duration::from_secs(15);
pub const GITHUB_POLL_EVERY: Duration = Duration::from_secs(30);
/// how long `frozen_tick` waits for an async freeze at hermit to move out of `ready` before treating `ready` as back
pub const FREEZE_SETTLE_MAX: Duration = Duration::from_secs(180);

/// Validate and normalize a GitHub CI wake condition.
pub fn validate_github_wait(mut g: GithubWait) -> Result<GithubWait> {
    let repo = crate::repos::parse_github_repo(&g.repo);
    if repo.is_empty() {
        return Err(anyhow!("bad GitHub repo {:?} (want OWNER/REPO)", g.repo));
    }
    g.repo = repo;
    g.sha = g.sha.trim().to_ascii_lowercase();
    let has_run = g.run_id.is_some();
    let has_sha = !g.sha.is_empty();
    if has_run == has_sha {
        return Err(anyhow!("github wait needs exactly one of runId or sha"));
    }
    if let Some(id) = g.run_id
        && id == 0
    {
        return Err(anyhow!("github runId must be > 0"));
    }
    if has_sha && (g.sha.len() != 40 || !g.sha.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Err(anyhow!(
            "bad commit sha {:?} (GitHub head_sha requires a full 40-char hex SHA)",
            g.sha
        ));
    }
    Ok(g)
}

/// The GitHub API path for checking `g`.
pub fn github_wait_path(g: &GithubWait) -> String {
    if let Some(id) = g.run_id {
        format!("/repos/{}/actions/runs/{id}", g.repo)
    } else {
        format!(
            "/repos/{}/actions/runs?head_sha={}&per_page=30",
            g.repo, g.sha
        )
    }
}

fn is_failure_conclusion(c: &str) -> bool {
    matches!(
        c,
        "failure" | "timed_out" | "action_required" | "startup_failure"
    )
}

/// Evaluate a GitHub API JSON body for `wait`. Returns `Some(why)` when the frozen session should thaw immediately
/// (completed run, fail-fast on a failing workflow run for `sha`, or all workflow runs for `sha` completed).
pub fn eval_github_wait(wait: &GithubWait, body: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(body).ok()?;
    if let Some(id) = wait.run_id {
        let status = v["status"].as_str()?;
        if status != "completed" {
            return None;
        }
        let conclusion = v["conclusion"].as_str().unwrap_or("done");
        let name = v["name"].as_str().unwrap_or("workflow");
        return Some(format!(
            "GitHub CI {} run {} ({}) completed ({})",
            wait.repo, id, name, conclusion
        ));
    }
    let runs = v["workflow_runs"].as_array()?;
    if runs.is_empty() {
        return None;
    }
    let short_sha = &wait.sha[..wait.sha.len().min(8)];
    // Fail-fast: wake immediately if any run on this commit already failed.
    for r in runs {
        if r["status"].as_str() == Some("completed")
            && let Some(c) = r["conclusion"].as_str()
            && is_failure_conclusion(c)
        {
            let name = r["name"].as_str().unwrap_or("workflow");
            let id = r["id"].as_u64().unwrap_or(0);
            return Some(format!(
                "GitHub CI {} ({}) failed fast: {} #{} ({})",
                wait.repo, short_sha, name, id, c
            ));
        }
    }
    if runs
        .iter()
        .all(|r| r["status"].as_str() == Some("completed"))
    {
        let ok = runs
            .iter()
            .filter(|r| {
                matches!(
                    r["conclusion"].as_str(),
                    Some("success" | "skipped" | "neutral")
                )
            })
            .count();
        return Some(format!(
            "GitHub CI {} ({}) completed ({}/{} green)",
            wait.repo,
            short_sha,
            ok,
            runs.len()
        ));
    }
    None
}

/// A GitHub API GET call `(status, body)` for CI polling (seam for tests).
pub type GithubCallFn = fn(&str) -> Result<(u16, Vec<u8>)>;

fn github_ci_call_live(path: &str) -> Result<(u16, Vec<u8>)> {
    let url = format!("https://api.github.com{path}");
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()?;
    let mut req = client
        .get(url)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "jarvis4");
    let tok = std::env::var("GITHUB_READ_TOKEN").unwrap_or_default();
    if !tok.is_empty() {
        req = req.header("Authorization", format!("Bearer {tok}"));
    }
    let resp = req.send()?;
    let st = resp.status().as_u16();
    Ok((
        st,
        crate::util::read_limited(resp, 512 << 10).unwrap_or_default(),
    ))
}

pub static GITHUB_CI_CALL: RwLock<GithubCallFn> = RwLock::new(github_ci_call_live);

static LAST_GH_POLL: LazyLock<Mutex<HashMap<String, Instant>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[cfg(test)]
pub fn clear_github_poll_cache() {
    LAST_GH_POLL
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
}

fn github_call(path: &str) -> Result<(u16, Vec<u8>)> {
    let f = *GITHUB_CI_CALL.read().unwrap_or_else(|e| e.into_inner());
    f(path)
}

/// a call to the fabric hermit as caller magpie (the router's pair): (status, body)
pub type HermitCallFn = fn(&str, &str, Option<&Value>) -> Result<(u16, Vec<u8>)>;

fn fabric_hermit_call_live(
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<(u16, Vec<u8>)> {
    let url = format!(
        "{}{path}",
        crate::router::env("FABRIC_HERMIT_URL", "").trim_end_matches('/')
    );
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()?;
    let mut req = client
        .request(reqwest::Method::from_bytes(method.as_bytes())?, url)
        .header(
            "Authorization",
            format!(
                "Bearer {}",
                crate::router::env("FABRIC_HERMIT_MAGPIE_TOKEN", "")
            ),
        )
        .header("Aviary-Protocol", "hermit-core=1");
    if let Some(b) = body {
        req = req
            .header("Content-Type", "application/json")
            .body(serde_json::to_vec(b)?);
    }
    let resp = req.send()?;
    let st = resp.status().as_u16();
    Ok((
        st,
        crate::util::read_limited(resp, 64 << 10).unwrap_or_default(),
    ))
}

/// a seam for tests
pub static FABRIC_HERMIT_CALL: RwLock<HermitCallFn> = RwLock::new(fabric_hermit_call_live);

fn hermit_call(method: &str, path: &str, body: Option<&Value>) -> Result<(u16, Vec<u8>)> {
    let f = *FABRIC_HERMIT_CALL.read().unwrap_or_else(|e| e.into_inner());
    f(method, path, body)
}

/// the conversation's sandbox `(state, phase, thaw_fallback)` at the fabric hermit (`("", "", false)` when it has none)
pub fn hermit_sandbox_status(conversation: &str) -> Result<(String, String, bool)> {
    let (code, b) = hermit_call(
        "GET",
        &format!("/v1/conversations/{conversation}/sandbox"),
        None,
    )?;
    if code == 404 {
        return Ok((String::new(), String::new(), false));
    }
    if code / 100 != 2 {
        return Err(anyhow!(
            "hermit: HTTP {code} {}",
            String::from_utf8_lossy(&b).trim()
        ));
    }
    let v: Value = serde_json::from_slice(&b).map_err(|e| anyhow!("hermit: {e}"))?;
    let pick_val = |name: &str| -> Option<&Value> {
        v.as_object().and_then(|o| {
            o.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v)
        })
    };
    let pick = |name: &str| -> String {
        pick_val(name)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let thaw_fallback = pick_val("thawFallback")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Ok((pick("state"), pick("phase"), thaw_fallback))
}

/// the conversation's sandbox `(state, phase)` at the fabric hermit (`("", "")` when it has none)
pub fn hermit_sandbox_info(conversation: &str) -> Result<(String, String)> {
    hermit_sandbox_status(conversation).map(|(st, phase, _)| (st, phase))
}

/// the conversation's sandbox state at the fabric hermit ("" when it has none)
pub fn hermit_sandbox_state(conversation: &str) -> Result<String> {
    hermit_sandbox_info(conversation).map(|(st, _)| st)
}

fn thaw_phase_waiting(phase: &str) -> String {
    match phase {
        "capacity" => "waking from time machine (waiting for fabric capacity)…".into(),
        "workspace" => "waking from time machine (preparing workspace)…".into(),
        "placing" => "waking from time machine (placing on fabric host)…".into(),
        "host" => "waking from time machine (launching fabric host)…".into(),
        "image" => "waking from time machine (pulling sandbox image)…".into(),
        "creating" | "create" => "waking from time machine (restoring sandbox snapshot)…".into(),
        "supervisor" => "waking from time machine (reconnecting supervisor)…".into(),
        "" => "waking from time machine…".into(),
        other => format!("waking from time machine ({other})…"),
    }
}

/// what a delivery of this kind is, in the command's words
pub fn time_machine_why(kind: &str) -> String {
    match kind {
        "wakeup" => "a scheduled wakeup".into(),
        "cron" => "a cron run".into(),
        "watch" | "watch-fail" => "a watch".into(),
        "request-outcome" => "a decision on an Inbox request".into(),
        "peer" => "a message from another session".into(),
        "resume-prompt" => "a message from Deyao".into(),
        _ => format!("a message ({kind})"),
    }
}

/// a frozen session whose sandbox hermit runs again is back (hermit thawed it at its until); one hermit no longer has
/// is lost to the time machine and goes as a lost machine does: (back, lost)
pub fn frozen_verdict(hermit_state: &str) -> (bool, bool) {
    match hermit_state {
        "ready" => (true, false),
        "" | "gone" => (false, true),
        _ => (false, false),
    }
}

/// True while a recently requested async freeze has not yet been observed as `frozen` at hermit, so a `ready`
/// status from hermit means the freeze is still running rather than that the session thawed.
pub fn freeze_still_settling(tm: Option<&TimeMachine>, now: GoTime) -> bool {
    let Some(tm) = tm else {
        return false;
    };
    if tm.confirmed_frozen || tm.waking_since.is_some() {
        return false;
    }
    if tm.until.is_some_and(|u| u.unix() <= now.unix()) {
        return false;
    }
    let elapsed = now.unix().saturating_sub(tm.since.unix());
    elapsed < FREEZE_SETTLE_MAX.as_secs() as i64
}

/// hermit resumes the conversation's frozen sandbox; it returns once hermit has it ready
pub fn thaw_sandbox(conv: &str) -> Result<()> {
    thaw_sandbox_within(conv, THAW_WAIT_MAX, Duration::from_secs(3))
}

pub fn thaw_sandbox_within(conv: &str, wait_max: Duration, every: Duration) -> Result<()> {
    thaw_sandbox_progress(conv, wait_max, every, |_| {})
}

pub fn thaw_sandbox_progress(
    conv: &str,
    wait_max: Duration,
    every: Duration,
    on_phase: impl FnMut(&str),
) -> Result<()> {
    thaw_sandbox_progress_outcome(conv, wait_max, every, on_phase).map(|_| ())
}

/// Thaws a frozen sandbox at hermit and returns `Ok(true)` if hermit had to fall back to a fresh boot from
/// `/workspace` instead of restoring frozen RAM.
pub fn thaw_sandbox_progress_outcome(
    conv: &str,
    wait_max: Duration,
    every: Duration,
    mut on_phase: impl FnMut(&str),
) -> Result<bool> {
    let path = format!("/v1/conversations/{conv}/sandbox/thaw");
    let (code, b) = hermit_call("POST", &path, None)?;
    if code / 100 != 2 {
        return Err(anyhow!(
            "the fabric would not thaw it: HTTP {code} {}",
            String::from_utf8_lossy(&b).trim()
        ));
    }
    let deadline = Instant::now() + wait_max;
    let mut last_phase = String::new();
    loop {
        if let Ok((st, phase, thaw_fallback)) = hermit_sandbox_status(conv) {
            if st == "ready" {
                return Ok(thaw_fallback);
            }
            if st == "starting" && phase != last_phase {
                last_phase = phase.clone();
                on_phase(&phase);
            }
            if st == "frozen" {
                // a freeze that finished after the first thaw: ask again
                let _ = hermit_call("POST", &path, None);
            }
            if st.is_empty() || st == "gone" || st == "releasing" {
                return Err(anyhow!(
                    "the session's sandbox is {} at the fabric: it could not come back",
                    crate::flows::or_state(&st)
                ));
            }
        }
        if Instant::now() > deadline {
            return Err(anyhow!(
                "the session is not back after {}",
                jarvis_go::fmt::duration_string(wait_max)
            ));
        }
        std::thread::sleep(every);
    }
}

/// True when a thaw error means the fabric hermit no longer has any live sandbox for the
/// conversation (e.g. HTTP 404 `no_sandbox` or state `gone`), so retrying thaw cannot succeed
/// and the session should recover by starting a new sandbox from its persistent fabric files.
pub fn thaw_error_is_gone(e: &anyhow::Error) -> bool {
    let msg = format!("{e:#}");
    msg.contains("HTTP 404")
        || msg.contains("no_sandbox")
        || msg.contains("sandbox is gone at the fabric")
        || msg.contains("sandbox is none at the fabric")
}

impl Router {
    /// the session goes into the time machine for `d` (the machine's own ask)
    pub fn freeze(&self, sid: &str, d: Duration) -> Result<TimeMachine> {
        self.freeze_with(sid, Some(d), None)
    }

    /// Validate and mark a fabric session frozen in router state, returning `(tm, conv, hermit_body)` so callers can
    /// either call hermit synchronously (`freeze_with`) or reply HTTP 202 to the sandbox before freezing (`POST /m/api/time-machine`).
    fn prepare_freeze(
        &self,
        sid: &str,
        d: Option<Duration>,
        github: Option<GithubWait>,
    ) -> Result<(TimeMachine, String, Value)> {
        if !crate::fabricrunner::fabric_enabled() {
            return Err(anyhow!(
                "the time machine needs the fabric, and this router has none"
            ));
        }
        if let Some(dur) = d
            && (dur.is_zero() || dur > TIME_MACHINE_MAX)
        {
            return Err(anyhow!(
                "a time between a second and {}, please",
                jarvis_go::fmt::duration_string(TIME_MACHINE_MAX)
            ));
        }
        let github = match github {
            Some(g) => Some(validate_github_wait(g)?),
            None => None,
        };
        let (state, runner, conv) = self.st.read(|p| {
            p.sessions
                .get(sid)
                .map(|s| {
                    (
                        s.state.clone(),
                        s.runner.clone(),
                        s.fabric
                            .as_ref()
                            .map(|f| f.conversation.clone())
                            .unwrap_or_default(),
                    )
                })
                .unwrap_or_default()
        });
        if runner != "fabric" || conv.is_empty() {
            return Err(anyhow!(
                "only a session on the fabric (gVisor) has the time machine"
            ));
        }
        if state != "started" {
            return Err(anyhow!(
                "the session is {}, not running",
                crate::flows::or_state(&state)
            ));
        }
        let until = d.map(|dur| GoTime::now().add_std(dur).utc());
        let body = match &until {
            Some(u) => json!({"until": u.rfc3339_nano()}),
            None => json!({}),
        };
        let tm = TimeMachine {
            since: GoTime::now().utc(),
            until,
            github,
            ..Default::default()
        };
        Ok((tm, conv, body))
    }

    fn record_frozen(&self, sid: &str, tm: &TimeMachine) {
        self.st.do_(|p| {
            if let Some(s) = p.sessions.get_mut(sid)
                && s.state == "started"
            {
                s.state = "frozen".into();
                s.time_machine = Some(tm.clone());
            }
        });
        LAST_GH_POLL
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(sid);
        match &tm.until {
            Some(u) => crate::logf!("[time-machine] {sid} frozen until {}", u.rfc3339()),
            None => crate::logf!("[time-machine] {sid} frozen (idle)"),
        }
    }

    pub(crate) fn revert_failed_freeze(&self, sid: &str, err: &str) {
        let now = GoTime::now().utc();
        self.st.do_(|p| {
            if let Some(s) = p.sessions.get_mut(sid)
                && s.state == "frozen"
            {
                s.state = "started".into();
                s.waiting.clear();
                if let Some(tm) = s.time_machine.as_mut()
                    && tm.back.is_none()
                {
                    tm.why = format!("freeze failed: {err}");
                    tm.back = Some(now);
                    tm.phase.clear();
                    tm.waking_since = None;
                }
            }
        });
        crate::logf!("[time-machine] {sid} deferred freeze failed: {err}");
    }

    /// freeze a fabric session with an optional duration and optional GitHub CI wake condition
    pub fn freeze_with(
        &self,
        sid: &str,
        d: Option<Duration>,
        github: Option<GithubWait>,
    ) -> Result<TimeMachine> {
        let (tm, conv, body) = self.prepare_freeze(sid, d, github)?;
        let (code, b) = hermit_call(
            "POST",
            &format!("/v1/conversations/{conv}/sandbox/freeze"),
            Some(&body),
        )?;
        if code / 100 != 2 {
            return Err(anyhow!(
                "the fabric would not freeze it: HTTP {code} {}",
                String::from_utf8_lossy(&b).trim()
            ));
        }
        self.record_frozen(sid, &tm);
        Ok(tm)
    }

    /// Freeze initiated by `time-machine` inside the sandbox: records `frozen` immediately so the HTTP 202 response
    /// flushes back to the CLI before hermit suspends the sandbox's TCP connection (preventing spurious exit-1 on thaw).
    pub fn freeze_from_machine(
        self: &Arc<Self>,
        sid: &str,
        d: Duration,
        github: Option<GithubWait>,
    ) -> Result<TimeMachine> {
        #[cfg(test)]
        {
            self.freeze_with(sid, Some(d), github)
        }
        #[cfg(not(test))]
        {
            let (tm, conv, body) = self.prepare_freeze(sid, Some(d), github)?;
            self.record_frozen(sid, &tm);
            let r = self.clone();
            let sid = sid.to_string();
            std::thread::spawn(move || {
                // Give the HTTP 202 reply time to flush through m-gateway and WireGuard to the CLI before pausing.
                std::thread::sleep(Duration::from_millis(250));
                match hermit_call(
                    "POST",
                    &format!("/v1/conversations/{conv}/sandbox/freeze"),
                    Some(&body),
                ) {
                    Ok((code, _)) if code / 100 == 2 => {}
                    Ok((code, b)) => r.revert_failed_freeze(
                        &sid,
                        &format!("HTTP {code} {}", String::from_utf8_lossy(&b).trim()),
                    ),
                    Err(e) => r.revert_failed_freeze(&sid, &format!("{e:#}")),
                }
            });
            Ok(tm)
        }
    }

    fn set_thaw_phase(&self, sid: &str, phase: &str) {
        let waiting = thaw_phase_waiting(phase);
        let phase_val = if phase.is_empty() { "starting" } else { phase };
        let now = GoTime::now().utc();
        self.st.do_(|p| {
            if let Some(s) = p.sessions.get_mut(sid)
                && s.state == "frozen"
            {
                s.waiting = waiting.clone();
                if let Some(tm) = s.time_machine.as_mut() {
                    tm.phase = phase_val.to_string();
                    if tm.waking_since.is_none() {
                        tm.waking_since = Some(now);
                    }
                }
            }
        });
    }

    fn clear_thaw_phase(&self, sid: &str) {
        self.st.do_(|p| {
            if let Some(s) = p.sessions.get_mut(sid) {
                s.waiting.clear();
                if let Some(tm) = s.time_machine.as_mut() {
                    tm.phase.clear();
                    tm.waking_since = None;
                }
            }
        });
    }

    /// Start thawing a frozen session in the background under the distributed `"thawing"` job lock.
    /// Idempotent when already thawing so repeated Resume clicks never race or spawn duplicate thaw threads.
    pub fn thaw_async(self: &Arc<Self>, sid: &str, why: &str) -> Result<()> {
        if self.ops.busy_of(sid).is_some_and(|b| b.kind == "thawing") {
            return Ok(());
        }
        let unlock = match self.lock(sid, "thawing") {
            Ok(u) => u,
            Err(e) => {
                if self.job_busy(sid) {
                    return Ok(());
                }
                return Err(e);
            }
        };
        let now = GoTime::now().utc();
        self.st.do_(|p| {
            if let Some(s) = p.sessions.get_mut(sid)
                && s.state == "frozen"
            {
                s.waiting = thaw_phase_waiting("");
                s.error.clear();
                if let Some(tm) = s.time_machine.as_mut() {
                    tm.phase = "starting".into();
                    if tm.waking_since.is_none() {
                        tm.waking_since = Some(now);
                    }
                }
            }
        });
        let r = self.clone();
        let sid = sid.to_string();
        let why = why.to_string();
        std::thread::spawn(move || {
            let mut done = Some(crate::flows::scopeguard(move || unlock.call()));
            if let Err(e) = r.thaw(&sid, &why) {
                crate::logf!("[time-machine] {sid}: the thaw failed: {e}");
                if thaw_error_is_gone(&e) {
                    // Release the "thawing" lock before starting recovery from the session's
                    // persistent fabric files so Resume works in one tap on kernel lines.
                    drop(done.take());
                    r.recover_thaw_fallback(&sid, &why);
                    return;
                }
                r.st.do_(|p| {
                    if let Some(s) = p.sessions.get_mut(&sid)
                        && s.state == "frozen"
                    {
                        s.waiting.clear();
                        s.error = format!("thaw failed: {e}");
                        if let Some(tm) = s.time_machine.as_mut() {
                            tm.phase.clear();
                            tm.waking_since = None;
                        }
                    }
                });
            }
        });
        Ok(())
    }

    /// a frozen session comes back (hermit resumes it in place, or restores it from S3 on any host), and is `started`
    /// again once hermit has it running; why is what the machine's command reports
    pub fn thaw(&self, sid: &str, why: &str) -> Result<()> {
        self.thaw_with_opts(sid, why, true)
    }

    /// Thaws a frozen session and, if hermit fell back to a fresh boot from `/workspace` (`thawFallback: true`),
    /// optionally delivers the Time Machine fallback wakeup prompt so the freshly booted session continues with `why`.
    pub fn thaw_with_opts(&self, sid: &str, why: &str, deliver_fallback: bool) -> Result<()> {
        let (conv, state) = self.st.read(|p| {
            p.sessions
                .get(sid)
                .map(|s| {
                    (
                        s.fabric
                            .as_ref()
                            .map(|f| f.conversation.clone())
                            .unwrap_or_default(),
                        s.state.clone(),
                    )
                })
                .unwrap_or_default()
        });
        if state != "frozen" {
            return Ok(());
        }
        crate::logf!("[time-machine] {sid} thawing ({why})");
        self.set_thaw_phase(sid, "");
        let res =
            thaw_sandbox_progress_outcome(&conv, THAW_WAIT_MAX, Duration::from_secs(3), |phase| {
                self.set_thaw_phase(sid, phase);
            });
        let fresh_boot_fallback = match res {
            Ok(fb) => fb,
            Err(e) => {
                self.clear_thaw_phase(sid);
                return Err(e);
            }
        };
        self.back(sid, why);
        if fresh_boot_fallback && deliver_fallback {
            crate::logf!(
                "[time-machine] {sid} thawed via fresh-boot fallback from /workspace; delivering wakeup prompt ({why})"
            );
            self.spawn_time_machine_fallback_delivery(sid);
        }
        Ok(())
    }

    /// Delivers the attested Time Machine fallback wakeup prompt to a session whose frozen RAM could not be restored
    /// and booted fresh from `/workspace`, falling back to `"continue"` on older session images.
    pub fn deliver_time_machine_fallback(self: &Arc<Self>, sid: &str) {
        let d = crate::types::Delivery {
            id: crate::util::rand_id(),
            kind: "time-machine-fallback".into(),
            ..Default::default()
        };
        match crate::schedule::deliver_vouched_hook(self, sid, d) {
            Ok(()) => {}
            Err(e) if format!("{e:#}").contains("unknown delivery kind") => {
                crate::logf!(
                    "[time-machine] {sid}: session image lacks time-machine-fallback; falling back to continue"
                );
                let fallback = crate::types::Delivery {
                    id: crate::util::rand_id(),
                    kind: "continue".into(),
                    ..Default::default()
                };
                if let Err(ce) = crate::schedule::deliver_vouched_hook(self, sid, fallback) {
                    crate::logf!("[time-machine] {sid}: fallback continue delivery failed: {ce:#}");
                }
            }
            Err(e) => {
                crate::logf!("[time-machine] {sid}: fallback wakeup delivery failed: {e:#}");
            }
        }
    }

    fn spawn_time_machine_fallback_delivery(&self, sid: &str) {
        let r = self.arc();
        let sid = sid.to_string();
        if r.deliver_hook
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
        {
            r.deliver_time_machine_fallback(&sid);
            return;
        }
        std::thread::spawn(move || {
            r.deliver_time_machine_fallback(&sid);
        });
    }

    /// Recovers a frozen session whose sandbox died during thaw (`thaw_error_is_gone`) by preserving the Time Machine
    /// wakeup reason (`why`), starting a fresh fabric boot from `/workspace` on kernel lines, and delivering the
    /// wakeup prompt once the fresh machine comes up instead of leaving the session failed.
    pub fn recover_thaw_fallback(self: &Arc<Self>, sid: &str, why: &str) {
        self.mark_frozen_lost_with_why(sid, why);
        let is_kernel = self
            .st
            .read(|p| p.sessions.get(sid).is_some_and(|s| s.kernel.is_some()));
        if !is_kernel {
            return;
        }
        crate::logf!(
            "[time-machine] {sid}: thaw lost sandbox; falling back to fresh boot from /workspace ({why})"
        );
        if let Err(re) = self.resume(sid, false) {
            crate::logf!("[time-machine] {sid}: recovery resume failed: {re:#}");
            return;
        }
        let r = self.clone();
        let sid = sid.to_string();
        std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(600);
            loop {
                let st = r.session_state(&sid).0;
                if st == "started" {
                    r.deliver_time_machine_fallback(&sid);
                    return;
                }
                if matches!(st.as_str(), "failed" | "paused" | "destroyed" | "")
                    || Instant::now() > deadline
                {
                    crate::logf!(
                        "[time-machine] {sid}: recovery fresh boot ended in state {st:?}; skipping wakeup delivery"
                    );
                    return;
                }
                std::thread::sleep(Duration::from_secs(3));
            }
        });
    }

    /// a fabric session the time machine has not brought back, and its conversation. Its state may have moved on from
    /// `frozen` (a pause or destroy under way sets `pausing` first), its record has not.
    pub fn frozen_conversation(&self, sid: &str) -> Option<String> {
        self.st.read(|p| {
            let s = p.sessions.get(sid)?;
            let f = s.fabric.as_ref()?;
            let tm = s.time_machine.as_ref()?;
            tm.back.is_none().then(|| f.conversation.clone())
        })
    }

    /// the frozen session runs again: its time machine says why, and a session still `frozen` is `started` (one a
    /// pause or destroy has moved on keeps that state)
    pub fn back(&self, sid: &str, why: &str) {
        let now = GoTime::now().utc();
        self.st.do_(|p| {
            let Some(s) = p.sessions.get_mut(sid) else {
                return;
            };
            if s.state == "frozen" {
                s.state = "started".into();
                s.waiting.clear();
                s.error.clear();
                if let Some(l) = s.live.as_mut() {
                    // Reset idle clock on thaw so autofreeze counts from when the session actually came back.
                    l.idle_since = now;
                    l.idle_status_at = 0;
                }
                if s.time_machine.is_none() {
                    s.time_machine = Some(TimeMachine {
                        since: now,
                        ..Default::default()
                    });
                }
            }
            if let Some(tm) = s.time_machine.as_mut() {
                tm.phase.clear();
                tm.waking_since = None;
                if tm.back.is_none() {
                    tm.why = why.to_string();
                    tm.back = Some(now);
                }
            }
        });
        crate::logf!("[time-machine] {sid} back ({why})");
    }

    /// Mark a frozen fabric session whose sandbox vanished from the fabric as lost: closes its
    /// time-machine record (so `frozen_conversation` returns `None` and Pause/Resume never try to
    /// thaw the gone sandbox) and populates `Session.lost` so `kernel_resume` kills the vanished
    /// machine and starts a new sandbox on the session's persistent fabric files.
    pub fn mark_frozen_lost(&self, sid: &str) {
        self.mark_frozen_lost_with_why(sid, "its frozen sandbox vanished");
    }

    pub fn mark_frozen_lost_with_why(&self, sid: &str, why: &str) {
        let (machine, conv) = self.st.read(|p| {
            p.sessions
                .get(sid)
                .map(|s| {
                    (
                        s.machine_id.clone(),
                        s.fabric
                            .as_ref()
                            .map(|f| f.conversation.clone())
                            .unwrap_or_default(),
                    )
                })
                .unwrap_or_default()
        });
        let detail = if !machine.is_empty() && !conv.is_empty() {
            crate::fabricrunner::fabric_machine_lost_detail(&conv, &machine)
        } else {
            None
        };
        let resume = self.lost_resume(sid);
        let now = GoTime::now().utc();
        let err = match &detail {
            Some(d) => format!(
                "its frozen sandbox is gone from the fabric ({d}); Resume starts it from its files"
            ),
            None => "its frozen sandbox is gone from the fabric (Resume starts it from its files)"
                .into(),
        };
        self.st.do_(|p| {
            let Some(s) = p.sessions.get_mut(sid) else {
                return;
            };
            if s.state != "frozen" {
                return;
            }
            s.state = "failed".into();
            s.waiting.clear();
            s.status.clear();
            s.error = err.clone();
            s.failed_at = Some(now);
            if !s.machine_id.is_empty() && s.lost.is_none() {
                s.lost = Some(crate::lostmachine::LostMachine {
                    machine: s.machine_id.clone(),
                    at: now,
                    seen: now,
                    fly_state: "released".into(),
                    fly: detail.clone().unwrap_or_default(),
                    resume: resume.clone(),
                });
            }
            if let Some(tm) = s.time_machine.as_mut()
                && tm.back.is_none()
            {
                tm.why = why.to_string();
                tm.back = Some(now);
            }
        });
        crate::logf!("[time-machine] {sid}: its frozen sandbox is gone at the fabric");
    }

    /// one pass of frozen_loop: reconciles any split-brain `started` fabric session that hermit already froze,
    /// marks each frozen session hermit runs again as back (once the async freeze has settled), marks one hermit no
    /// longer has as failed, thaws any overdue `until` timer as a safety net, and polls GitHub CI wake conditions.
    pub fn frozen_tick(&self) {
        // Reconcile split-brain and unilateral Spot evacuation/migration: a `started` fabric session
        // (not just thawed, or whose live last_report is >15s old) whose sandbox is actually `frozen` or `starting`
        // at hermit is moved to `frozen` with `waking_since` + `phase` so hermit-jarvis + magpie keep the active
        // turn alive instead of aborting on sandbox.unreachable.
        let started: Vec<(String, String)> = self.st.read(|p| {
            p.sessions
                .iter()
                .filter(|(_, s)| {
                    if s.state != "started" || s.runner != "fabric" {
                        return false;
                    }
                    let report_stale = s.live.as_ref().is_some_and(|l| {
                        !l.last_report.is_zero()
                            && l.last_report.since() > time::Duration::seconds(15)
                    });
                    let not_just_thawed = s
                        .time_machine
                        .as_ref()
                        .and_then(|tm| tm.back)
                        .is_none_or(|b| b.since() >= time::Duration::seconds(60));
                    not_just_thawed || report_stale
                })
                .filter_map(|(id, s)| {
                    s.fabric
                        .as_ref()
                        .map(|f| (id.clone(), f.conversation.clone()))
                })
                .collect()
        });
        for (id, conv) in started {
            if self.busy(&id) {
                continue;
            }
            let Ok((st, hermit_phase)) = hermit_sandbox_info(&conv) else {
                continue;
            };
            if matches!(st.as_str(), "frozen" | "starting") {
                let now = GoTime::now().utc();
                let mut fixed = false;
                let phase = if hermit_phase.is_empty() && st == "starting" {
                    "starting".to_string()
                } else {
                    hermit_phase.clone()
                };
                self.st.do_(|p| {
                    if let Some(s) = p.sessions.get_mut(&id)
                        && s.state == "started"
                    {
                        s.state = "frozen".into();
                        s.time_machine = Some(TimeMachine {
                            since: now,
                            until: None,
                            waking_since: Some(now),
                            phase: phase.clone(),
                            confirmed_frozen: true,
                            ..Default::default()
                        });
                        fixed = true;
                    }
                });
                if fixed {
                    crate::logf!(
                        "[time-machine] {id} reconciled fabric sandbox state={st} phase={phase}"
                    );
                }
            }
        }

        let all: Vec<(String, String, Option<TimeMachine>)> = self.st.read(|p| {
            p.sessions
                .iter()
                .filter(|(_, s)| s.state == "frozen")
                .filter_map(|(id, s)| {
                    s.fabric
                        .as_ref()
                        .map(|f| (id.clone(), f.conversation.clone(), s.time_machine.clone()))
                })
                .collect()
        });
        for (id, conv, tm) in all {
            let Ok((st, phase, thaw_fallback)) = hermit_sandbox_status(&conv) else {
                continue;
            };
            if matches!(st.as_str(), "frozen" | "starting")
                && tm.as_ref().is_some_and(|t| !t.confirmed_frozen)
            {
                self.st.do_(|p| {
                    if let Some(t) = p
                        .sessions
                        .get_mut(&id)
                        .and_then(|s| s.time_machine.as_mut())
                    {
                        t.confirmed_frozen = true;
                    }
                });
            }
            let until = tm.as_ref().and_then(|t| t.until);
            let gh = tm.as_ref().and_then(|t| t.github.clone());
            match frozen_verdict(&st) {
                (true, _) => {
                    if freeze_still_settling(tm.as_ref(), GoTime::now().utc()) {
                        continue;
                    }
                    self.back(&id, "the time");
                    if thaw_fallback {
                        crate::logf!(
                            "[time-machine] {id} returned via fresh-boot fallback; delivering wakeup prompt (the time)"
                        );
                        self.spawn_time_machine_fallback_delivery(&id);
                    }
                }
                (_, true) => {
                    if until.is_some_and(|u| u.since() >= time::Duration::ZERO)
                        || tm.as_ref().is_some_and(|t| t.waking_since.is_some())
                    {
                        self.arc().recover_thaw_fallback(&id, "the time");
                    } else {
                        self.mark_frozen_lost(&id);
                    }
                }
                _ => {
                    if st == "starting" {
                        // hermit is already thawing (either from until or manual wake): surface its phase in the UI
                        self.set_thaw_phase(&id, &phase);
                        continue;
                    }
                    // Safety net: if `until` passed >30s ago and hermit still lists the sandbox as `frozen`, ask hermit
                    // to thaw it so a missed wake_due never strands the session.
                    if st == "frozen"
                        && let Some(u) = until
                        && u.since() >= time::Duration::seconds(30)
                        && !self.busy(&id)
                    {
                        if let Err(e) = self.thaw(&id, "the time") {
                            crate::logf!("[time-machine] {id}: overdue until thaw failed: {e:#}");
                            if thaw_error_is_gone(&e) {
                                self.arc().recover_thaw_fallback(&id, "the time");
                            }
                        }
                        continue;
                    }
                    if let Some(wait) = gh {
                        let poll_now = {
                            let mut map = LAST_GH_POLL.lock().unwrap_or_else(|e| e.into_inner());
                            let due = map
                                .get(&id)
                                .is_none_or(|t| t.elapsed() >= GITHUB_POLL_EVERY);
                            if due {
                                map.insert(id.clone(), Instant::now());
                            }
                            due
                        };
                        if poll_now
                            && let Ok((code, body)) = github_call(&github_wait_path(&wait))
                            && code / 100 == 2
                            && let Some(why) = eval_github_wait(&wait, &body)
                            && let Err(e) = self.thaw(&id, &why)
                        {
                            crate::logf!("[time-machine] {id}: GitHub CI thaw failed: {e:#}");
                            if thaw_error_is_gone(&e) {
                                self.arc().recover_thaw_fallback(&id, &why);
                            }
                        }
                    }
                }
            }
        }
    }

    pub fn frozen_loop(self: &Arc<Self>) {
        if !crate::fabricrunner::fabric_enabled() {
            return;
        }
        loop {
            std::thread::sleep(FROZEN_TICK_EVERY);
            self.frozen_tick();
        }
    }

    fn time_machine_view(&self, sid: &str) -> Option<Value> {
        self.st.read(|p| {
            let s = p.sessions.get(sid)?;
            let mut out = json!({"frozen": s.state == "frozen"});
            if let Some(tm) = &s.time_machine {
                out["since"] = json!(tm.since);
                out["until"] = json!(tm.until);
                out["why"] = json!(tm.why);
                out["back"] = json!(tm.back);
            }
            Some(out)
        })
    }
}

pub fn register_time_machine(reg: &mut Registrar) {
    reg.m("POST /m/api/time-machine", |r, w, _, machine, body| {
        let sid = match r.machine_session(machine) {
            Ok(s) => s,
            Err(e) => return write_json(w, 403, &json!({"error": e.to_string()})),
        };
        #[derive(Deserialize)]
        struct In {
            seconds: i64,
            #[serde(default)]
            github: Option<GithubWait>,
        }
        let Ok(input) = serde_json::from_slice::<In>(body) else {
            return write_json(w, 400, &json!({"error": "a body {seconds, github?}"}));
        };
        let d = Duration::from_secs(u64::try_from(input.seconds).unwrap_or(0));
        match r.freeze_from_machine(&sid, d, input.github) {
            Ok(tm) => write_json(
                w,
                202,
                &json!({"frozen": true, "until": tm.until, "github": tm.github}),
            ),
            Err(e) => write_json(w, 409, &json!({"error": e.to_string()})),
        }
    });
    reg.m("GET /m/api/time-machine", |r, w, _, machine, _| {
        let sid = match r.machine_session(machine) {
            Ok(s) => s,
            Err(e) => return write_json(w, 403, &json!({"error": e.to_string()})),
        };
        match r.time_machine_view(&sid) {
            Some(v) => write_json(w, 200, &v),
            None => write_json(w, 404, &json!({"error": "no such session"})),
        }
    });
}
