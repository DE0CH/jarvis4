//! timemachine_test.go
use crate::fabricrunner::{FABRIC_FORCE, FabricLine};
use crate::testutil::*;
use crate::timemachine::{FABRIC_HERMIT_CALL, TimeMachine, frozen_verdict};
use crate::vouch::Delivery;
use jarvis_go::GoTime;
use serde_json::Value;
use std::sync::Mutex;
use std::sync::atomic::Ordering;
use std::time::Duration;

/// a fake fabric hermit: the conversation's sandbox state, the calls it got
static FAKE: Mutex<(String, Vec<String>)> = Mutex::new((String::new(), Vec::new()));

fn fake_call(method: &str, path: &str, body: Option<&Value>) -> anyhow::Result<(u16, Vec<u8>)> {
    let mut f = FAKE.lock().unwrap_or_else(|e| e.into_inner());
    let b = body.map_or("null".to_string(), |b| b.to_string());
    f.1.push(format!("{method} {path} {b}"));
    if path.ends_with("/freeze") {
        f.0 = "frozen".into();
    } else if path.ends_with("/thaw") {
        f.0 = "ready".into();
    }
    if f.0.is_empty() {
        return Ok((404, br#"{"code":"no_sandbox"}"#.to_vec()));
    }
    let out = serde_json::json!({"id": "0190f6c2-0000-7000-8000-000000000001", "state": f.0});
    Ok((200, out.to_string().into_bytes()))
}

/// installs the fake with this state; undone when the guard goes
struct FakeHermit;

impl FakeHermit {
    fn install(state: &str) -> FakeHermit {
        *FAKE.lock().unwrap_or_else(|e| e.into_inner()) = (state.into(), vec![]);
        *FABRIC_HERMIT_CALL
            .write()
            .unwrap_or_else(|e| e.into_inner()) = fake_call;
        FABRIC_FORCE.store(true, Ordering::SeqCst);
        FakeHermit
    }
    fn saw(&self, prefix: &str) -> bool {
        FAKE.lock()
            .unwrap_or_else(|e| e.into_inner())
            .1
            .iter()
            .any(|c| c.starts_with(prefix))
    }
    fn calls(&self) -> Vec<String> {
        FAKE.lock().unwrap_or_else(|e| e.into_inner()).1.clone()
    }
}

impl Drop for FakeHermit {
    fn drop(&mut self) {
        FABRIC_FORCE.store(false, Ordering::SeqCst);
    }
}

fn fabric_session(r: &crate::router::Router, id: &str, machine: &str) {
    add_session(r, id, "started", machine, false);
    r.st.do_(|d| {
        if let Some(s) = d.sessions.get_mut(id) {
            s.runner = "fabric".into();
            s.fabric = Some(FabricLine {
                conversation: format!("c-{id}"),
                machine: machine.into(),
                ..Default::default()
            });
        }
    });
}

/// time-machine: the machine's ask freezes its fabric sandbox until then and the session is frozen; a delivery (here
/// an Inbox decision's outcome, which goes only into a running session) thaws it first and the machine reads why it is
/// back; Resume thaws too; only a fabric session has the time machine
#[test]
fn the_time_machine_freezes_and_any_delivery_thaws() {
    let _s = serial();
    let f = FakeHermit::install("ready");
    let r = new_test_router();
    fabric_session(&r, "sT", "x01");
    let m = new_test_machine(&r, "x01");
    let h = r.machine_handler();

    let (code, out) = m.do_(&h, "POST", "/m/api/time-machine", r#"{"seconds": 7200}"#);
    assert!(code == 202 && out["frozen"] == true, "{code} {out}");
    assert_eq!(r.session_state("sT").0, "frozen");
    assert!(
        f.saw("POST /v1/conversations/c-sT/sandbox/freeze {\"until\":\""),
        "{:?}",
        f.calls()
    );
    let (_, out) = m.do_(&h, "GET", "/m/api/time-machine", "");
    assert_eq!(out["frozen"], true, "{out}");
    // a frozen session is not frozen again, and a delivery thaws it before it goes in (the machine here answers
    // nothing, so the delivery itself fails after the thaw: what is checked is the thaw)
    let (code, _) = m.do_(&h, "POST", "/m/api/time-machine", r#"{"seconds": 60}"#);
    assert_eq!(code, 409, "frozen twice");
    let _ = r.deliver_vouched_running(
        "sT",
        Delivery {
            kind: "request-outcome".into(),
            ..Default::default()
        },
    );
    assert!(
        f.saw("POST /v1/conversations/c-sT/sandbox/thaw"),
        "an outcome did not thaw it: {:?}",
        f.calls()
    );
    assert_eq!(r.session_state("sT").0, "started", "after the thaw");
    let (_, out) = m.do_(&h, "GET", "/m/api/time-machine", "");
    assert!(
        out["frozen"] == false
            && out["why"] == "a decision on an Inbox request"
            && !out["back"].is_null(),
        "{out}"
    );

    // Resume (the app, or hermit-jarvis for the chat) thaws a frozen session
    let (code, _) = m.do_(&h, "POST", "/m/api/time-machine", r#"{"seconds": 60}"#);
    assert_eq!(code, 202, "not frozen again");
    r.resume("sT", false).unwrap_or_else(|e| panic!("{e:#}"));
    wait_for("started after Resume", || {
        r.session_state("sT").0 == "started"
    });

    // a session on Fly or AWS has none
    add_session(&r, "sF", "started", "m2", false);
    let m2 = new_test_machine(&r, "m2");
    let (code, out) = m2.do_(&h, "POST", "/m/api/time-machine", r#"{"seconds": 60}"#);
    assert!(
        code == 409 && out["error"].as_str().is_some_and(|e| e.contains("fabric")),
        "{code} {out}"
    );
    // nor a time out of range
    let (code, _) = m.do_(&h, "POST", "/m/api/time-machine", r#"{"seconds": 0}"#);
    assert_eq!(code, 409, "0 s taken");
}

/// hermit thaws a frozen sandbox at its until by itself: the router's loop finds it running again (back, "the time");
/// one hermit no longer has fails the session (Resume starts it from its files)
#[test]
fn frozen_verdicts() {
    for (state, back, lost) in [
        ("ready", true, false),
        ("frozen", false, false),
        ("starting", false, false),
        ("releasing", false, false),
        ("gone", false, true),
        ("", false, true),
    ] {
        assert_eq!(frozen_verdict(state), (back, lost), "{state:?}");
    }
    let r = new_test_router();
    fabric_session(&r, "sB", "x02");
    r.st.do_(|d| {
        if let Some(s) = d.sessions.get_mut("sB") {
            s.state = "frozen".into();
            s.time_machine = Some(TimeMachine {
                since: GoTime::now(),
                ..Default::default()
            });
        }
    });
    r.back("sB", "the time");
    let s =
        r.st.read(|d| d.sessions.get("sB").cloned().unwrap_or_default());
    let tm = s.time_machine.clone().unwrap_or_default();
    assert!(
        s.state == "started" && tm.why == "the time" && tm.back.is_some(),
        "{} {tm:?}",
        s.state
    );
}

/// the loop: a frozen session hermit runs again is back ("the time"); one hermit no longer has is failed
#[test]
fn the_frozen_loop_brings_back_and_fails() {
    let _s = serial();
    let _f = FakeHermit::install("ready");
    let r = new_test_router();
    fabric_session(&r, "sR", "x03");
    r.st.do_(|d| {
        if let Some(s) = d.sessions.get_mut("sR") {
            s.state = "frozen".into();
        }
    });
    r.frozen_tick();
    let s =
        r.st.read(|d| d.sessions.get("sR").cloned().unwrap_or_default());
    assert_eq!(s.state, "started");
    assert_eq!(s.time_machine.unwrap_or_default().why, "the time");

    *FAKE.lock().unwrap_or_else(|e| e.into_inner()) = (String::new(), vec![]);
    r.st.do_(|d| {
        if let Some(s) = d.sessions.get_mut("sR") {
            s.state = "frozen".into();
        }
    });
    r.frozen_tick();
    let s =
        r.st.read(|d| d.sessions.get("sR").cloned().unwrap_or_default());
    assert!(
        s.state == "failed" && s.error.contains("frozen sandbox is gone") && s.failed_at.is_some(),
        "{s:?}"
    );
}

/// a frozen session's final snapshot (its pause, its destroy): the machine answers nothing while frozen, so the router
/// thaws it first and asks it once it reports again (2026-11-19: "silent since", the snapshot never asked for).
/// Through Pause, which sets `pausing` before it asks: the frozen record is the time machine's, not the state (the
/// fabric replica, the same day)
#[test]
fn a_frozen_session_is_thawed_for_its_final_snapshot() {
    let _s = serial();
    let rg = Rig::with(|c| c.snapshot_stall = Duration::from_millis(200));
    let _dms = capture_dm(&rg);
    rg.silent_after_secs.store(2, Ordering::SeqCst);
    let f = FakeHermit::install("frozen");
    rg.running_m2(false);
    let twenty_ago = GoTime::from_unix(GoTime::now().unix() - 20 * 60);
    rg.st.do_(|d| {
        if let Some(s) = d.sessions.get_mut("s1") {
            s.state = "frozen".into();
            s.runner = "fabric".into();
            s.fabric = Some(FabricLine {
                conversation: "c-s1".into(),
                machine: "m2".into(),
                ..Default::default()
            });
            s.time_machine = Some(TimeMachine {
                since: twenty_ago,
                ..Default::default()
            });
            if let Some(l) = s.live.as_mut() {
                l.last_report = twenty_ago; // frozen since: no report
            }
        }
    });
    // the machine reports again once thawed
    let r2 = rg.t.r.clone();
    let reporter = std::thread::spawn(move || {
        for _ in 0..1000 {
            let thawed = FAKE
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .1
                .iter()
                .any(|c| c.starts_with("POST /v1/conversations/c-s1/sandbox/thaw"));
            if thawed {
                r2.st.do_(|d| {
                    if let Some(l) = d.sessions.get_mut("s1").and_then(|s| s.live.as_mut()) {
                        l.last_report = GoTime::now();
                    }
                });
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    });
    rg.pause("s1").unwrap_or_else(|e| panic!("{e:#}"));
    // no snapshot comes from the test's machine: the pause fails at the stall, after asking for it
    rg.wait_action_end("s1", "failed")
        .unwrap_or_else(|e| panic!("{e:#}"));
    let _ = reporter.join();
    assert!(
        f.saw("POST /v1/conversations/c-s1/sandbox/thaw"),
        "not thawed (calls {:?})",
        f.calls()
    );
    let s = rg.session("s1");
    let tm = s.time_machine.clone().unwrap_or_default();
    assert!(
        !s.snapshot_failed.contains("silent since")
            && tm.back.is_some()
            && tm.why == "its final snapshot",
        "not asked for its snapshot after the thaw: {:?} {tm:?}",
        s.snapshot_failed
    );
}

/// New session offers the fabric with a fabric hermit, and not without one
#[test]
fn new_session_offers_the_fabric_with_a_hermit() {
    let _s = serial();
    let offered = || {
        crate::awsrunner::session_runners()
            .iter()
            .any(|g| g.id == "fabric")
    };
    assert!(!offered(), "offered without a fabric hermit");
    let _f = FakeHermit::install("ready");
    assert!(offered(), "not offered with a fabric hermit");
}

#[test]
fn github_ci_wait_validation_and_evaluation() {
    use crate::timemachine::{
        GithubWait, eval_github_wait, github_wait_path, validate_github_wait,
    };

    let run = validate_github_wait(GithubWait {
        repo: "DE0CH/aviary".into(),
        run_id: Some(42),
        sha: String::new(),
    })
    .unwrap_or_else(|e| panic!("{e:#}"));
    assert_eq!(
        github_wait_path(&run),
        "/repos/DE0CH/aviary/actions/runs/42"
    );
    assert_eq!(
        eval_github_wait(&run, br#"{"status":"in_progress","name":"ci"}"#),
        None
    );
    let Some(why) = eval_github_wait(
        &run,
        br#"{"status":"completed","conclusion":"success","name":"ci"}"#,
    ) else {
        panic!("expected completed run to wake");
    };
    assert!(
        why.contains("DE0CH/aviary") && why.contains("42") && why.contains("success"),
        "{why}"
    );

    let full_sha = "ABC1234DEF56789012345678901234567890ABCD";
    let sha = validate_github_wait(GithubWait {
        repo: "DE0CH/jarvis4".into(),
        run_id: None,
        sha: full_sha.into(),
    })
    .unwrap_or_else(|e| panic!("{e:#}"));
    assert_eq!(sha.sha, full_sha.to_ascii_lowercase());
    assert_eq!(
        eval_github_wait(&sha, br#"{"workflow_runs":[]}"#),
        None,
        "no runs yet"
    );
    // Fail-fast even when another run is still in progress
    let Some(fail) = eval_github_wait(
        &sha,
        br#"{"workflow_runs":[
            {"id":1,"name":"ci","status":"completed","conclusion":"failure"},
            {"id":2,"name":"deploy","status":"in_progress","conclusion":null}
        ]}"#,
    ) else {
        panic!("expected fail-fast wake");
    };
    assert!(
        fail.contains("failed fast") && fail.contains("ci"),
        "{fail}"
    );
    // Wait until all complete when none failed
    assert_eq!(
        eval_github_wait(
            &sha,
            br#"{"workflow_runs":[
                {"id":1,"name":"ci","status":"completed","conclusion":"success"},
                {"id":2,"name":"deploy","status":"in_progress","conclusion":null}
            ]}"#
        ),
        None
    );
    let Some(ok) = eval_github_wait(
        &sha,
        br#"{"workflow_runs":[
            {"id":1,"name":"ci","status":"completed","conclusion":"success"},
            {"id":2,"name":"deploy","status":"completed","conclusion":"skipped"}
        ]}"#,
    ) else {
        panic!("expected all-completed wake");
    };
    assert!(ok.contains("2/2 green"), "{ok}");

    // Bad inputs rejected
    assert!(
        validate_github_wait(GithubWait {
            repo: "not-a-repo".into(),
            run_id: Some(1),
            sha: String::new(),
        })
        .is_err()
    );
    assert!(
        validate_github_wait(GithubWait {
            repo: "DE0CH/aviary".into(),
            run_id: Some(1),
            sha: "abcdef1".into(),
        })
        .is_err()
    );
    assert!(
        validate_github_wait(GithubWait {
            repo: "DE0CH/aviary".into(),
            run_id: None,
            sha: "xyz!".into(),
        })
        .is_err()
    );
}

#[test]
fn time_machine_thaws_when_github_ci_completes() {
    use crate::timemachine::{GITHUB_CI_CALL, clear_github_poll_cache};
    static GH_REPLY: Mutex<String> = Mutex::new(String::new());
    fn fake_gh(_path: &str) -> anyhow::Result<(u16, Vec<u8>)> {
        let s = GH_REPLY.lock().unwrap_or_else(|e| e.into_inner()).clone();
        Ok((200, s.into_bytes()))
    }

    let _s = serial();
    let f = FakeHermit::install("ready");
    let prev = *GITHUB_CI_CALL.read().unwrap_or_else(|e| e.into_inner());
    *GITHUB_CI_CALL.write().unwrap_or_else(|e| e.into_inner()) = fake_gh;

    let r = new_test_router();
    fabric_session(&r, "sGH", "x09");
    let m = new_test_machine(&r, "x09");
    let h = r.machine_handler();

    let (code, out) = m.do_(
        &h,
        "POST",
        "/m/api/time-machine",
        r#"{"seconds": 7200, "github": {"repo": "DE0CH/aviary", "runId": 99}}"#,
    );
    assert!(code == 202 && out["frozen"] == true, "{code} {out}");

    // Still in progress -> remains frozen
    *GH_REPLY.lock().unwrap_or_else(|e| e.into_inner()) =
        r#"{"status":"in_progress","name":"ci"}"#.into();
    r.frozen_tick();
    assert_eq!(r.session_state("sGH").0, "frozen");

    // Completed -> thaws immediately with CI reason
    clear_github_poll_cache();
    *GH_REPLY.lock().unwrap_or_else(|e| e.into_inner()) =
        r#"{"status":"completed","conclusion":"success","name":"ci"}"#.into();
    r.frozen_tick();
    assert_eq!(r.session_state("sGH").0, "started");
    assert!(f.saw("POST /v1/conversations/c-sGH/sandbox/thaw"));
    let (_, out) = m.do_(&h, "GET", "/m/api/time-machine", "");
    assert!(
        out["frozen"] == false
            && out["why"]
                .as_str()
                .is_some_and(|w| w.contains("DE0CH/aviary")
                    && w.contains("99")
                    && w.contains("success")),
        "{out}"
    );

    *GITHUB_CI_CALL.write().unwrap_or_else(|e| e.into_inner()) = prev;
}

#[test]
fn idle_autopilot_pauses_fabric_and_spot_budget_rates() {
    use crate::autopilot::{DEFAULT_PILOT, Liveness, idle_action_for};
    use crate::awsbudget::{AWS_FABRIC_REGION, aws_instance_rate, aws_instance_rate_for};

    let _s = serial();
    let _f = FakeHermit::install("ready");
    let l = Liveness::default();
    let (act, dur) = idle_action_for("fabric", &l, None, false, &DEFAULT_PILOT);
    assert_eq!(act, "pause");
    assert_eq!(dur, DEFAULT_PILOT.idle_pause);

    let (act_w, dur_w) = idle_action_for("fabric", &l, None, true, &DEFAULT_PILOT);
    assert_eq!(act_w, "pause");
    assert_eq!(dur_w, DEFAULT_PILOT.idle_pause_scheduled);

    let (od, ok1) = aws_instance_rate(AWS_FABRIC_REGION, "m7i.xlarge");
    let (sp, ok2) = aws_instance_rate_for(AWS_FABRIC_REGION, "m7i.xlarge", true);
    assert!(ok1 && ok2 && sp < od * 0.5, "spot={sp} od={od}");

    let (od_nvme, ok3) = aws_instance_rate(AWS_FABRIC_REGION, "m6id.xlarge");
    let (sp_nvme, ok4) = aws_instance_rate_for(AWS_FABRIC_REGION, "m6id.xlarge", true);
    assert!(
        ok3 && ok4 && sp_nvme < od_nvme * 0.5,
        "m6id spot={sp_nvme} od={od_nvme}"
    );
}

#[test]
fn frozen_tick_thaws_when_until_is_overdue_and_resets_idle_clock() {
    let _s = serial();
    let f = FakeHermit::install("frozen");
    let r = new_test_router();
    fabric_session(&r, "sOver", "x10");
    let past = GoTime::now().add(time::Duration::minutes(-5)).utc();
    r.st.do_(|d| {
        if let Some(s) = d.sessions.get_mut("sOver") {
            s.state = "frozen".into();
            s.live = Some(crate::autopilot::Liveness {
                idle_since: GoTime::now().add(time::Duration::hours(-2)).utc(),
                idle_status_at: 12345,
                ..Default::default()
            });
            s.time_machine = Some(crate::timemachine::TimeMachine {
                since: GoTime::now().add(time::Duration::hours(-1)).utc(),
                until: Some(past),
                ..Default::default()
            });
        }
    });
    r.frozen_tick();
    assert!(f.saw("POST /v1/conversations/c-sOver/sandbox/thaw"));
    let s =
        r.st.read(|d| d.sessions.get("sOver").cloned().unwrap_or_default());
    assert_eq!(s.state, "started");
    assert_eq!(
        s.time_machine.as_ref().map(|t| t.why.as_str()),
        Some("the time")
    );
    let live = s.live.as_ref().expect("live");
    assert!(
        live.idle_since.since() < time::Duration::seconds(30),
        "idle_since should reset on thaw"
    );
    assert_eq!(live.idle_status_at, 0);
}

#[test]
fn vanished_frozen_sandbox_marks_lost_and_clears_frozen_conversation() {
    use crate::timemachine::thaw_error_is_gone;

    assert!(thaw_error_is_gone(&anyhow::anyhow!(
        r#"the fabric would not thaw it: HTTP 404 {{"code":"no_sandbox","message":"no live sandbox for this conversation"}}"#
    )));
    assert!(thaw_error_is_gone(&anyhow::anyhow!(
        "the session's sandbox is gone at the fabric: it could not come back"
    )));
    assert!(!thaw_error_is_gone(&anyhow::anyhow!(
        "the fabric would not thaw it: HTTP 503 busy"
    )));

    let _s = serial();
    let _f = FakeHermit::install("");
    let r = new_test_router();
    fabric_session(&r, "sVan", "x11");
    r.st.do_(|d| {
        if let Some(s) = d.sessions.get_mut("sVan") {
            s.state = "frozen".into();
            s.time_machine = Some(TimeMachine {
                since: GoTime::now(),
                ..Default::default()
            });
        }
    });
    assert!(r.frozen_conversation("sVan").is_some());
    r.frozen_tick();
    let s =
        r.st.read(|d| d.sessions.get("sVan").cloned().unwrap_or_default());
    assert_eq!(s.state, "failed");
    assert!(s.error.contains("frozen sandbox is gone"), "{s:?}");
    assert!(
        s.lost
            .as_ref()
            .is_some_and(|l| l.machine == "x11" && l.fly_state == "released"),
        "expected Session.lost to be populated: {s:?}"
    );
    assert!(
        r.frozen_conversation("sVan").is_none(),
        "frozen_conversation must be None once vanished so Resume/Pause never tries to thaw it"
    );
    assert!(
        r.lost_resume("sVan").contains("fabric sandbox"),
        "fabric lost_resume should explain files stay on the fabric"
    );
}

#[test]
fn vanished_frozen_fabric_kernel_session_resumes_without_prior_snapshot() {
    use super::kernelline::{kernel_session, lost_rig};

    let (kr, sid, m1) = lost_rig();
    let _f = FakeHermit::install("");
    // Simulate a frozen fabric session whose first machine never paused (no signed snapshot)
    // and then vanished at the fabric while frozen.
    kr.st.do_(|d| {
        if let Some(s) = d.sessions.get_mut(&sid) {
            s.state = "frozen".into();
            s.runner = "fabric".into();
            s.fabric = Some(FabricLine {
                conversation: format!("c-{sid}"),
                machine: m1.id.clone(),
                ..Default::default()
            });
            s.time_machine = Some(TimeMachine {
                since: GoTime::now(),
                ..Default::default()
            });
        }
    });
    kr.frozen_tick();
    let s = kernel_session(&kr, &sid);
    assert!(
        s.state == "failed" && s.lost.is_some() && kr.frozen_conversation(&sid).is_none(),
        "{s:?}"
    );
    let op = kr.lc_begin(&sid, "resume");
    let refused = kr.kernel_resume_lost(&s, &op);
    assert!(
        !refused,
        "fabric session with persistent files must not be refused for lacking a pause snapshot"
    );
    let after = kernel_session(&kr, &sid);
    assert!(
        after.machine_id.is_empty() && after.lost.is_none() && after.no_snapshot.is_empty(),
        "{after:?}"
    );
}

#[test]
fn silent_fabric_kernel_session_self_recovers_on_pause_without_deadlock() {
    use super::kernelline::{kernel_session, lost_rig};
    use crate::autopilot::Liveness;

    let (kr, sid, m1) = lost_rig();
    let silent_at = GoTime::from_unix(GoTime::now().unix() - 3600).utc();
    kr.st.do_(|d| {
        if let Some(s) = d.sessions.get_mut(&sid) {
            s.state = "started".into();
            s.booted = m1.id.clone();
            s.runner = "fabric".into();
            s.fabric = Some(FabricLine {
                conversation: format!("c-{sid}"),
                machine: m1.id.clone(),
                ..Default::default()
            });
            s.live = Some(Liveness {
                last_report: silent_at,
                ..Default::default()
            });
        }
    });
    // Non-forced destroy still keeps the machine so a permanent archive isn't silently dropped.
    assert!(
        !kr.final_snapshot_and_kill_for(&sid, &m1.id, true, false),
        "non-forced destroy of a silent fabric session must still keep the machine for archive safety"
    );
    let kept = kernel_session(&kr, &sid);
    assert!(
        kept.state == "failed" && kept.snapshot_failed.contains("silent since"),
        "{kept:?}"
    );

    // Pause / restart / resume on a silent fabric session force-destroys the wedged sandbox
    // without setting no_snapshot, preserving /workspace and transcript externally.
    assert!(
        kr.final_snapshot_and_kill_next(&sid, &m1.id, None),
        "silent fabric session must self-recover instead of deadlocking in keep_machine"
    );
    let after = kernel_session(&kr, &sid);
    assert!(
        after.snapshot_failed.is_empty() && after.no_snapshot.is_empty(),
        "{after:?}"
    );
}

#[test]
fn thaw_async_404_marks_frozen_session_lost_instead_of_wedging() {
    fn always_404(_m: &str, _p: &str, _b: Option<&Value>) -> anyhow::Result<(u16, Vec<u8>)> {
        Ok((
            404,
            br#"{"code":"no_sandbox","message":"no live sandbox for this conversation"}"#.to_vec(),
        ))
    }

    let _s = serial();
    let _f = FakeHermit::install("frozen");
    *FABRIC_HERMIT_CALL
        .write()
        .unwrap_or_else(|e| e.into_inner()) = always_404;

    let r = new_test_router();
    fabric_session(&r, "s404", "x12");
    r.st.do_(|d| {
        if let Some(s) = d.sessions.get_mut("s404") {
            s.state = "frozen".into();
            s.time_machine = Some(TimeMachine {
                since: GoTime::now(),
                ..Default::default()
            });
        }
    });
    r.thaw_async("s404", "Resume")
        .unwrap_or_else(|e| panic!("{e:#}"));
    wait_for("marked lost after 404 thaw", || {
        r.st.read(|d| {
            d.sessions
                .get("s404")
                .is_some_and(|s| s.state == "failed" && s.lost.is_some())
        })
    });
    assert!(r.frozen_conversation("s404").is_none());
}

#[test]
fn frozen_tick_records_thaw_phase_and_revert_restores_started() {
    let _s = serial();
    let _f = FakeHermit::install("starting");
    let r = new_test_router();
    fabric_session(&r, "sPh", "x13");
    r.st.do_(|d| {
        if let Some(s) = d.sessions.get_mut("sPh") {
            s.state = "frozen".into();
            s.time_machine = Some(TimeMachine {
                since: GoTime::now(),
                ..Default::default()
            });
        }
    });
    r.frozen_tick();
    let tm = r.st.read(|d| {
        d.sessions
            .get("sPh")
            .and_then(|s| s.time_machine.clone())
            .expect("time_machine")
    });
    assert_eq!(tm.phase, "starting");
    assert!(tm.waking_since.is_some());

    r.revert_failed_freeze("sPh", "HTTP 500 boom");
    let s =
        r.st.read(|d| d.sessions.get("sPh").cloned().expect("session"));
    assert_eq!(s.state, "started");
    let tm = s.time_machine.expect("time_machine");
    assert!(tm.why.contains("freeze failed: HTTP 500 boom"));
    assert!(tm.phase.is_empty());
    assert!(tm.waking_since.is_none());
    assert!(tm.back.is_some());
}

#[test]
fn frozen_tick_waits_for_async_freeze_to_settle_and_reconciles_split_brain() {
    use crate::timemachine::freeze_still_settling;

    let now = GoTime::now().utc();
    assert!(!freeze_still_settling(None, now));
    assert!(freeze_still_settling(
        Some(&TimeMachine {
            since: now,
            ..Default::default()
        }),
        now,
    ));
    assert!(!freeze_still_settling(
        Some(&TimeMachine {
            since: now,
            confirmed_frozen: true,
            ..Default::default()
        }),
        now,
    ));
    assert!(!freeze_still_settling(
        Some(&TimeMachine {
            since: now,
            until: Some(GoTime::from_unix(now.unix() - 1)),
            ..Default::default()
        }),
        now,
    ));
    assert!(!freeze_still_settling(
        Some(&TimeMachine {
            since: GoTime::from_unix(now.unix() - 300),
            ..Default::default()
        }),
        now,
    ));

    let _s = serial();
    let _f = FakeHermit::install("ready");
    let r = new_test_router();
    fabric_session(&r, "sAsync", "x14");
    r.st.do_(|d| {
        if let Some(s) = d.sessions.get_mut("sAsync") {
            s.state = "frozen".into();
            s.time_machine = Some(TimeMachine {
                since: GoTime::now().utc(),
                ..Default::default()
            });
        }
    });

    // While hermit is still completing the async freeze and reports `ready`, stay `frozen`.
    r.frozen_tick();
    assert_eq!(r.session_state("sAsync").0, "frozen");

    // Once hermit reports `frozen`, mark confirmed_frozen.
    *FAKE.lock().unwrap_or_else(|e| e.into_inner()) = ("frozen".into(), vec![]);
    r.frozen_tick();
    assert_eq!(r.session_state("sAsync").0, "frozen");
    let confirmed = r.st.read(|d| {
        d.sessions
            .get("sAsync")
            .and_then(|s| s.time_machine.as_ref())
            .is_some_and(|tm| tm.confirmed_frozen)
    });
    assert!(confirmed);

    // After confirmed_frozen, `ready` genuinely means hermit thawed it -> `started`.
    *FAKE.lock().unwrap_or_else(|e| e.into_inner()) = ("ready".into(), vec![]);
    r.frozen_tick();
    assert_eq!(r.session_state("sAsync").0, "started");

    // Split-brain reconciliation: a `started` fabric session whose sandbox is actually `frozen` at
    // hermit (and was not just thawed) is reconciled back to `frozen`.
    fabric_session(&r, "sSplit", "x15");
    r.st.do_(|d| {
        if let Some(s) = d.sessions.get_mut("sSplit") {
            s.state = "started".into();
            s.runner = "fabric".into();
            s.time_machine = Some(TimeMachine {
                since: GoTime::from_unix(now.unix() - 600),
                back: Some(GoTime::from_unix(now.unix() - 500)),
                why: "the time".into(),
                ..Default::default()
            });
        }
    });
    *FAKE.lock().unwrap_or_else(|e| e.into_inner()) = ("frozen".into(), vec![]);
    r.frozen_tick();
    assert_eq!(r.session_state("sSplit").0, "frozen");
    let split_confirmed = r.st.read(|d| {
        d.sessions
            .get("sSplit")
            .and_then(|s| s.time_machine.as_ref())
            .is_some_and(|tm| tm.confirmed_frozen)
    });
    assert!(split_confirmed);
}

#[test]
fn frozen_tick_tracks_spot_evacuation_started_to_frozen_to_started() {
    let _s = serial();
    let _f = FakeHermit::install("starting");
    let r = new_test_router();
    let now = GoTime::now().utc();
    fabric_session(&r, "sSpot", "x16");
    r.st.do_(|d| {
        if let Some(s) = d.sessions.get_mut("sSpot") {
            // Even if recently thawed, a stale last_report (>15s) triggers evacuation polling
            s.live = Some(crate::autopilot::Liveness {
                last_report: GoTime::from_unix(now.unix() - 30),
                ..Default::default()
            });
            s.time_machine = Some(TimeMachine {
                since: GoTime::from_unix(now.unix() - 40),
                back: Some(GoTime::from_unix(now.unix() - 20)),
                why: "recent thaw".into(),
                ..Default::default()
            });
        }
    });

    // Hermit reports `starting` (unilateral Spot evacuation / migration) -> router transitions to `frozen`
    r.frozen_tick();
    let s =
        r.st.read(|d| d.sessions.get("sSpot").cloned().unwrap_or_default());
    assert_eq!(s.state, "frozen", "expected frozen during Spot evacuation");
    let tm = s.time_machine.as_ref().expect("time_machine");
    assert!(tm.until.is_none());
    assert!(tm.waking_since.is_some());
    assert!(tm.confirmed_frozen);
    assert_eq!(tm.phase, "starting");

    // Once hermit finishes migrating and reports `ready` -> router transitions back to `started`
    *FAKE.lock().unwrap_or_else(|e| e.into_inner()) = ("ready".into(), vec![]);
    r.frozen_tick();
    let s =
        r.st.read(|d| d.sessions.get("sSpot").cloned().unwrap_or_default());
    assert_eq!(
        s.state, "started",
        "expected started once migration finishes"
    );
    let tm = s.time_machine.as_ref().expect("time_machine");
    assert!(tm.waking_since.is_none());
    assert!(tm.phase.is_empty());
    assert!(tm.back.is_some());
}

#[test]
fn thaw_fresh_boot_fallback_preserves_why_and_delivers_wakeup_prompt() {
    fn fallback_hermit(m: &str, p: &str, _b: Option<&Value>) -> anyhow::Result<(u16, Vec<u8>)> {
        if m == "POST" && p.ends_with("/sandbox/thaw") {
            return Ok((202, br#"{"state":"starting","phase":"creating"}"#.to_vec()));
        }
        Ok((
            200,
            br#"{"state":"ready","phase":"","thawFallback":true}"#.to_vec(),
        ))
    }

    let _s = serial();
    let _f = FakeHermit::install("frozen");
    *FABRIC_HERMIT_CALL
        .write()
        .unwrap_or_else(|e| e.into_inner()) = fallback_hermit;

    let r = new_test_router();
    let delivered: std::sync::Arc<Mutex<Vec<(String, String)>>> =
        std::sync::Arc::new(Mutex::new(Vec::new()));
    let cap = delivered.clone();
    *r.deliver_hook.write().unwrap_or_else(|e| e.into_inner()) =
        Some(std::sync::Arc::new(move |_, sid, d| {
            cap.lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((sid.to_string(), d.kind));
            Ok(())
        }));

    fabric_session(&r, "sFb", "x17");
    r.st.do_(|d| {
        if let Some(s) = d.sessions.get_mut("sFb") {
            s.state = "frozen".into();
            s.time_machine = Some(TimeMachine {
                since: GoTime::now().utc(),
                confirmed_frozen: true,
                ..Default::default()
            });
        }
    });

    r.thaw("sFb", "GitHub CI DE0CH/aviary run 123 completed (success)")
        .unwrap_or_else(|e| panic!("{e:#}"));

    let s =
        r.st.read(|d| d.sessions.get("sFb").cloned().unwrap_or_default());
    assert_eq!(s.state, "started");
    let tm = s.time_machine.as_ref().expect("time_machine");
    assert_eq!(tm.why, "GitHub CI DE0CH/aviary run 123 completed (success)");
    assert!(tm.back.is_some());
    let got = delivered.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert_eq!(
        got,
        vec![("sFb".to_string(), "time-machine-fallback".to_string())]
    );
}

#[test]
fn thaw_gone_fallback_preserves_wakeup_why_instead_of_overwriting() {
    let _s = serial();
    let _f = FakeHermit::install("gone");
    let r = new_test_router();
    fabric_session(&r, "sGoneWhy", "x18");
    r.st.do_(|d| {
        if let Some(s) = d.sessions.get_mut("sGoneWhy") {
            s.state = "frozen".into();
            s.time_machine = Some(TimeMachine {
                since: GoTime::now().utc(),
                confirmed_frozen: true,
                ..Default::default()
            });
        }
    });

    r.recover_thaw_fallback(
        "sGoneWhy",
        "GitHub CI DE0CH/aviary run 999 completed (success)",
    );
    let s =
        r.st.read(|d| d.sessions.get("sGoneWhy").cloned().unwrap_or_default());
    let tm = s.time_machine.as_ref().expect("time_machine");
    assert_eq!(tm.why, "GitHub CI DE0CH/aviary run 999 completed (success)");
    assert!(tm.back.is_some());
}
