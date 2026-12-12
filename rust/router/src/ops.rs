//! Read-only operator summary (`GET /api/ops`): kernel health, AWS instances + monthly spend vs cap, Hetzner runners,
//! Gemini Ultra quota, and Browserbase spend. Admits Deyao's Access login or `hermit-jarvis` (via `require_deyao_or_device`)
//! so `chat.deyaochen.com/ops/` can render Jarvis 4's operational state in one call.

use crate::awsrunner::list_aws_machines;
use crate::http::Registrar;
use crate::router::Router;
use jarvis_go::GoTime;
use jarvis_nethttp::{Req, W, write_json};
use serde_json::{Map, Value, json};
use std::sync::Arc;

impl Router {
    /// Assemble the read-only ops snapshot. Each subsystem is best-effort so a single unavailable backend
    /// (e.g. missing AWS key or unconfigured Gemini login) reports its own status instead of failing the whole summary.
    pub fn ops_summary(&self, refresh_gemini: bool) -> Value {
        let now = GoTime::now();

        // Kernel health + currently serving copy
        let mut kernel = match self.kernel_health_view() {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        let serving = if self.kernel.is_some() {
            self.serving_copy()
        } else {
            String::new()
        };
        kernel.insert("serving".into(), Value::String(serving));

        // AWS instances + monthly spend vs cap
        let (instances, aws_err) = match list_aws_machines() {
            Err(e) => (vec![], Some(format!("AWS: {e:#}"))),
            Ok(ins) => (self.machines_view(&ins, now), None),
        };
        let machine_attention = instances.iter().filter(|m| !m.attention.is_empty()).count() as i64;
        let budget = self.load_budget_view();

        // Hetzner runners
        let (runners, runner_attention) = self.runners_for_machines();

        // Gemini Ultra quota + API credits
        let gemini = match self.gemini.usage(&self.st, refresh_gemini) {
            Ok(resp) => serde_json::to_value(&resp).unwrap_or(Value::Null),
            Err(e) => json!({"connected": false, "error": crate::util::err_text(&e)}),
        };

        // Browserbase monthly spend vs cap
        let browserbase = self.load_bb_budget_view();

        json!({
            "checkedAt": now.utc(),
            "attention": machine_attention + runner_attention,
            "kernel": Value::Object(kernel),
            "aws": {
                "instances": instances,
                "attention": machine_attention,
                "configError": aws_err,
                "budget": budget,
            },
            "runners": runners,
            "gemini": gemini,
            "browserbase": browserbase,
        })
    }
}

pub fn register_ops(reg: &mut Registrar) {
    let pattern = "GET /api/ops";
    reg.app_patterns.insert(pattern.to_string(), true);
    let r: Arc<Router> = reg.r.clone();
    let r2 = r.clone();
    let h = r.require_deyao_or_device(Arc::new(move |w: &mut W, req: &mut Req| {
        let refresh = req.query("refresh") == "1" || req.query("refresh") == "true";
        let mut summary = r2.ops_summary(refresh);
        if (req.query("fabric") == "1" || req.query("fabric") == "true")
            && let Some(obj) = summary.as_object_mut()
        {
            let tz = req.query("tz");
            match crate::fabricops::fetch_snapshot((!tz.is_empty()).then_some(tz.as_str())) {
                Ok(snap) => {
                    obj.insert("fabricSnapshot".into(), snap);
                }
                Err(err) => {
                    obj.insert("fabricError".into(), Value::String(err));
                }
            }
        }
        write_json(w, 200, &summary);
    }));
    reg.handle(pattern, h);
}
