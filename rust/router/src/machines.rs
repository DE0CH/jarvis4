//! The Machines view: every AWS EC2 session instance (live from EC2 with the router's read-only key) and the Hetzner
//! runners (runners.rs), each with the session it belongs to or none. Whatever stands out is flagged in amber.
//!
//! Destroying an orphan EC2 instance goes through the kernel spawner's destroy call; the router allows it only for an
//! instance that belongs to no session and is older than ORPHAN_MIN_AGE.

use crate::awsrunner::{Instance, list_aws_machines};
use crate::http::{Registrar, write_err};
use crate::router::{Busy, Router};
use crate::state::Persisted;
use anyhow::{Result, anyhow};
use jarvis_go::GoTime;
use jarvis_nethttp::write_json;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::RwLock;

/// a machine younger than this may be a Start in flight (the spawner creates it before the router records it)
pub const ORPHAN_MIN_AGE: time::Duration = time::Duration::minutes(15);

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct MachineView {
    pub id: String,
    pub name: String,
    pub state: String,
    pub region: String,
    pub size: String,
    /// e.g. "m6i.large"
    pub guest: String,
    pub image: String,
    pub created: String,
    pub updated: String,
    /// "" = no session
    #[serde(rename = "sessionId")]
    pub session_id: String,
    /// the session's current machine
    pub current: bool,
    #[serde(rename = "routerUrl")]
    pub router_url: String,
    pub test: bool,
    /// why Destroy isn't offered ("" = it is)
    #[serde(rename = "noDestroy")]
    pub no_destroy: String,
    /// why it stands out (stopped, failed, no session), "" = it doesn't
    pub attention: String,
}

pub fn sort_machine_views(ms: &mut [MachineView]) {
    ms.sort_by(|a, b| b.created.cmp(&a.created).then_with(|| a.id.cmp(&b.id)));
}

pub fn attention_of(state: &str, created: &GoTime, session_id: &str, now: GoTime) -> String {
    if session_id.is_empty() {
        if !created.is_zero() && now.sub(created) < ORPHAN_MIN_AGE {
            return String::new();
        }
        return "belongs to no session".into();
    }
    match state {
        "started" | "created" => String::new(),
        other => format!("machine is {other}"),
    }
}

/// why the instance may not be destroyed from the Machines view, or "" when it may. Called with the state held.
pub fn orphan_refusal(d: &Persisted, i: &Instance, now: GoTime) -> String {
    let sid = d.machines.get(&i.id);
    if let Some(sid) = sid
        && d.sessions.contains_key(sid)
    {
        return format!("it belongs to session {sid}: pause or destroy the session");
    }
    if sid.is_none()
        && (d.started.contains_key(&i.id) || d.certs.contains_key(&i.id))
        && let Some(s) = d
            .sessions
            .values()
            .find(|s| s.machine_id == i.id || s.booted == i.id)
    {
        return format!(
            "it belongs to session {}: pause or destroy the session",
            s.id
        );
    }
    if !i.launched.is_zero() && now.sub(&i.launched) >= ORPHAN_MIN_AGE {
        String::new()
    } else {
        format!(
            "it is less than {} minutes old and may be a session still starting",
            ORPHAN_MIN_AGE.whole_minutes()
        )
    }
}

/// the spawner's destroy; tests swap it
pub type KillFn = fn(&Router, &str) -> Result<()>;

fn orphan_kill_live(r: &Router, id: &str) -> Result<()> {
    let Some(k) = &r.kernel else {
        return Err(anyhow!("this box runs no kernel"));
    };
    k.call("spawner", "POST", "/destroy", Some(&json!({"id": id})))
        .map(|_| ())
}

pub static ORPHAN_KILL: RwLock<KillFn> = RwLock::new(orphan_kill_live);

pub fn or_dash(s: &str) -> &str {
    if s.trim().is_empty() { "-" } else { s }
}

impl Router {
    /// the list, newest first; pure (tests)
    pub fn machines_view(&self, ins: &[Instance], now: GoTime) -> Vec<MachineView> {
        let mut out: Vec<MachineView> = self.st.do_(|d| {
            ins.iter()
                .filter(|i| i.state != "destroyed")
                .map(|i| {
                    let mut v = MachineView {
                        id: i.id.clone(),
                        name: i.id.clone(),
                        state: i.state.clone(),
                        region: i.region.clone(),
                        guest: i.type_.clone(),
                        created: if i.launched.is_zero() {
                            String::new()
                        } else {
                            i.launched.utc().rfc3339()
                        },
                        ..Default::default()
                    };
                    if let Some(sid) = d.machines.get(&i.id) {
                        v.session_id = sid.clone();
                        v.current = d.sessions.get(sid).is_some_and(|s| s.machine_id == i.id);
                    }
                    v.no_destroy = orphan_refusal(d, i, now);
                    v.attention = attention_of(&i.state, &i.launched, &v.session_id, now);
                    v
                })
                .collect()
        });
        sort_machine_views(&mut out);
        out
    }

    /// destroy an AWS instance that belongs to no session (re-checked against a fresh EC2 list)
    pub fn destroy_orphan(&self, id: &str) -> Result<()> {
        let ins = list_aws_machines().map_err(|e| anyhow!("AWS: {e:#}"))?;
        let Some(m) = ins
            .into_iter()
            .rfind(|m| m.id == id && m.state != "destroyed")
        else {
            return Err(anyhow!("no AWS instance {id}"));
        };
        let why = self.st.do_(|d| orphan_refusal(d, &m, GoTime::now()));
        if !why.is_empty() {
            return Err(Busy(format!("machine {id} is not destroyed from here: {why}")).into());
        }
        (*ORPHAN_KILL.read().unwrap_or_else(|e| e.into_inner()))(self, id)?;
        crate::logf!(
            "machine {id} ({}) destroyed from the Machines view: it belonged to no session",
            or_dash(&m.region)
        );
        Ok(())
    }
}

pub fn register_machines(reg: &mut Registrar) {
    reg.app("GET /api/machines", |r, w, _| {
        let now = GoTime::now();
        let (machines, config_err) = match list_aws_machines() {
            Err(e) => (vec![], Some(format!("AWS: {e:#}"))),
            Ok(ins) => (r.machines_view(&ins, now), None),
        };
        let machine_attention = machines.iter().filter(|m| !m.attention.is_empty()).count() as i64;
        let (runners, runner_attention) = r.runners_for_machines();
        write_json(
            w,
            200,
            &json!({"machines": machines, "runners": runners,
                "attention": machine_attention + runner_attention,
                "configError": config_err, "checkedAt": now.utc()}),
        );
    });
    reg.app("POST /api/machines/{id}/destroy", |r, w, req| {
        match r.destroy_orphan(&req.path_value("id")) {
            Err(e) => write_err(w, &e),
            Ok(()) => write_json(w, 200, &json!({"ok": true, "id": req.path_value("id")})),
        }
    });
}
