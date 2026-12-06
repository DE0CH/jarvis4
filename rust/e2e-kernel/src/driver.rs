//! `e2e-kernel driver`: a kernel line's whole life on the fabric replica: it plays the iPhone (phone.rs) to set
//! the kernel up, then a new session on the kernel (the phone signs its source), waits for its machine to boot from its
//! kernel documents and pull its secrets, pauses it (its snapshot goes into the next source), resumes it (a new machine
//! restores that snapshot), flips kernel copies (blue → green → blue), and destroys it (the source burns).

use crate::phone::{
    Phone, env, harness_runs, logf, must, read_session, router, s, step, wait_for,
};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::time::Duration;

const MIN15: Duration = Duration::from_secs(15 * 60);

/// a session's running machine once it booted from its kernel documents and its harness runs
fn running(id: &str, what: &str) -> Result<String> {
    let mut m = String::new();
    wait_for(what, MIN15, || {
        let (sess, _) = read_session(id);
        let Some(x) = sess else { return Ok(false) };
        if x["state"] == "failed" {
            bail!("{what}: the session failed: {}", s(&x["error"]));
        }
        let mid = s(&x["machineId"]);
        if x["state"] == "started" && !mid.is_empty() && x["booted"] == mid && harness_runs(&x) {
            m = mid.to_string();
            return Ok(true);
        }
        Ok(false)
    })?;
    Ok(m)
}

/// a kernel release onto copy `to` (its components start fresh: `release`, which answers their "role=URL,…"), then
/// the root key's roster of it, which retires the serving copy's members and names its empty secrets as secretsBoot;
/// the router flips (kernelflip.rs) and `to` serves
fn flip(
    p: &Phone,
    copies: &mut std::collections::BTreeMap<String, String>,
    serving: &mut String,
    to: &str,
    release: &mut dyn FnMut(&str) -> Result<String>,
) -> Result<()> {
    let r = router();
    step(&format!(
        "a kernel release onto {to}: its components start fresh, the root key signs its roster (the {serving} \
         members retired, its empty secrets as secretsBoot), the router hands {serving} over to it"
    ));
    copies.insert(to.into(), release(to)?);
    let next = crate::phone::identities(&copies[to])?;
    let cur = crate::phone::identities(&copies[serving.as_str()])?;
    let mut ro = jarvis_sig::Roster {
        copy: to.into(),
        ..Default::default()
    };
    for m in next {
        if m.role == "secrets" {
            ro.secrets_boot = Some(m);
        } else {
            ro.members.push(m);
        }
    }
    for m in cur {
        if m.role == "secrets" {
            ro.members.push(m); // the keys the kit derives, the same in both copies
        } else {
            ro.retired.push(m);
        }
    }
    let out = p.post_roster(&ro)?;
    if out["flip"] != to {
        bail!("the router took {to}'s roster without a flip: {out}");
    }
    wait_for(
        &format!("the flip to {to}"),
        Duration::from_secs(300),
        || {
            let k = must("GET", &format!("{r}/api/kernel"), None)?;
            Ok(
                k["roster"]["serving"] == to
                    && k["roster"]["next"].is_null()
                    && k["serves"] == true,
            )
        },
    )?;
    logf(&format!("the {to} copy serves"));
    *serving = to.into();
    Ok(())
}

/// a pause and a resume of the session on the kernel that serves now: its machine m killed into a source, a new
/// machine from it → that machine
fn pause_resume(id: &str, m: &str, what: &str) -> Result<String> {
    let r = router();
    must(
        "POST",
        &format!("{r}/api/sessions/{id}/pause"),
        Some(&json!({})),
    )?;
    wait_for(&format!("paused {what}"), MIN15, || {
        let (sess, _) = read_session(id);
        let Some(x) = sess else { return Ok(false) };
        if x["state"] == "failed" {
            bail!("pause {what}: the session failed: {}", s(&x["error"]));
        }
        let Ok(cert) = serde_json::from_str::<Value>(s(&x["kernel"]["sourceCert"]["payload"]))
        else {
            return Ok(false);
        };
        let pred = s(&cert["pred"]);
        Ok(x["state"] == "paused" && (pred == format!("fabric-{m}") || pred == format!("aws-{m}")))
    })?;
    must(
        "POST",
        &format!("{r}/api/sessions/{id}/resume"),
        Some(&json!({})),
    )?;
    let m2 = running(id, &format!("the machine {what}"))?;
    if m2 == m {
        bail!("the resume {what} ran on the same machine");
    }
    logf(&format!("machine {m2} booted {what}"));
    Ok(m2)
}

/// `release(copy)` starts that copy's components fresh (their volumes kept) and answers their "role=URL,…"
pub fn main(release: &mut dyn FnMut(&str) -> Result<String>) -> Result<()> {
    let r = router();
    let p = Phone::new()?;
    step(
        "the roster: the root key registered, every component's fresh keys vouched for in one root-signed document",
    );
    p.roster()?;
    step(
        "the kernel's secrets: a Reset with the test master key and the seed its kit derives, naming the phone and \
         the root key; the roster again, naming the keys secrets serves with now",
    );
    p.claim()?;
    p.runner_credentials()?;
    step("the root grant: ⊤ on the sink, signed by the root key");
    p.root_grant()?;

    step("a new session on the kernel; the phone signs its source");
    let runner = env("E2E_RUNNER");
    let mut ns = json!({"label": "e2e on the kernel", "harness": "opencode", "size": "small"});
    if !runner.is_empty() {
        ns["runner"] = json!(runner);
    }
    let created = must("POST", &format!("{r}/api/sessions"), Some(&ns))?;
    let id = s(&created["id"]).to_string();
    let mut a = Value::Null;
    wait_for("the approval", Duration::from_secs(60), || {
        let st = must("GET", &format!("{r}/api/state"), None)?;
        for x in st["approvals"].as_array().into_iter().flatten() {
            if x["session"] == id.as_str() {
                a = x.clone();
            }
        }
        Ok(!a.is_null())
    })?;
    if a["kind"] != "kernel-source" {
        bail!("approval kind {}", a["kind"]);
    }
    let challenge = s(&a["challenge"]["payload"]).to_string();
    let c: Value = serde_json::from_str(&challenge)?;
    logf(&format!(
        "source {}, image {}",
        s(&c["succ"]),
        s(&c["source"]["image"])
    ));
    let ps = p.phone.sign(challenge.as_bytes());
    must(
        "POST",
        &format!("{r}/api/approvals/{}/respond", s(&a["id"])),
        Some(&json!({"signature": ps})),
    )?;

    let m1 = running(
        &id,
        "the first machine to boot from its kernel documents and pull its secrets",
    )?;
    logf(&format!("machine {m1} booted"));

    step("pause: the snapshot goes into the next source");
    must(
        "POST",
        &format!("{r}/api/sessions/{id}/pause"),
        Some(&json!({})),
    )?;
    let mut snap = String::new();
    wait_for("paused", MIN15, || {
        let (sess, _) = read_session(&id);
        let Some(x) = sess else { return Ok(false) };
        if x["state"] == "failed" {
            bail!("pause: the session failed: {}", s(&x["error"]));
        }
        let sc = &x["kernel"]["sourceCert"];
        if x["state"] != "paused" || sc.is_null() {
            return Ok(false);
        }
        let Ok(cert) = serde_json::from_str::<Value>(s(&sc["payload"])) else {
            return Ok(false);
        };
        let pred = s(&cert["pred"]);
        if pred == format!("fabric-{m1}") || pred == format!("aws-{m1}") {
            snap = s(&cert["source"]["snapshot"]).to_string();
            return Ok(true);
        }
        Ok(false)
    })?;
    if snap.len() < 12 {
        bail!("the paused source names no snapshot");
    }
    logf(&format!(
        "paused into a source holding snapshot {}…",
        &snap[..12]
    ));

    step("resume: a new machine from that source restores the snapshot");
    must(
        "POST",
        &format!("{r}/api/sessions/{id}/resume"),
        Some(&json!({})),
    )?;
    let m2 = running(&id, "the second machine")?;
    if m2 == m1 {
        bail!("the resume ran on the same machine");
    }
    logf(&format!("machine {m2} booted from the snapshot"));
    // a kernel release is a copy flip (docs/PLAN-cluster.md "Releases: the copy flip"): onto green, the line goes on
    // (green's spawner kills the machine blue's made, green's notarizer defines the source, green's secrets serves the
    // next machine), and back onto blue started again (a rollback)
    let mut copies = std::collections::BTreeMap::from([("blue".to_string(), env("E2E_KERNEL"))]);
    let mut serving = "blue".to_string();
    let mut m2 = m2;
    for to in ["green", "blue"] {
        flip(&p, &mut copies, &mut serving, to, release)?;
        m2 = pause_resume(&id, &m2, &format!("after the flip to {to}"))?;
    }

    step("destroy: archived, its source burned");
    must(
        "POST",
        &format!("{r}/api/sessions/{id}/destroy?force=1"),
        Some(&json!({})),
    )?;
    wait_for("the destroy", MIN15, || {
        let (sess, burned) = read_session(&id);
        Ok(sess.is_none() && burned)
    })?;
    println!("e2e kernel: ok");
    Ok(())
}

