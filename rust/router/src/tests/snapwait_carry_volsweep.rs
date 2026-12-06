//! snapwait, carry and volsweep tests

use crate::core::Doc;
use crate::testutil::{Rig, TestServer, add_session, capture_dm, new_test_router_with, wait_for};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn progress(i: i64) -> String {
    jarvis_go::marshal(
        &json!({"phase": "uploading", "done": i * 1000, "total": 100000, "sent": i * 500, "elapsedMs": i * 100}),
    )
}

/// the wait has no overall limit (DECISIONS 214): a snapshot whose progress reports keep moving is waited for well past
/// the stall window, and arrives
#[test]
fn a_snapshot_making_progress_is_waited_for() {
    // twenty report intervals: a loaded test box's hiccup of a second isn't a stall (ten flaked with 360 tests at once)
    let rg = Rig::with(|c| c.snapshot_stall = Duration::from_secs(2));
    rg.running_m2(false);
    rg.pause("s1").unwrap_or_else(|e| panic!("{e:#}"));
    wait_for("asked", || rg.snapshot_awaited("m2"));
    let m = rg.machine("m2");
    let h = rg.machine_handler();
    for i in 1..=40 {
        // 4 s, two stall windows
        let (code, _) = m.do_(&h, "POST", "/m/snapshot-progress", &progress(i));
        assert_eq!(code, 200);
        std::thread::sleep(Duration::from_millis(100));
        let s = rg.session("s1");
        assert_eq!(
            s.state, "pausing",
            "after {i} reports: {}",
            s.snapshot_failed
        );
    }
    rg.write_snapshot("m2", &rg.files.clone());
    rg.snapshot_arrived("m2");
    rg.wait_action_end("s1", "paused")
        .unwrap_or_else(|e| panic!("{e:#}"));
}

/// a live machine repeating the same numbers makes no progress: the wait ends after the stall window
#[test]
fn repeated_progress_numbers_stall() {
    let rg = Rig::with(|c| c.snapshot_stall = Duration::from_millis(300));
    let _dms = capture_dm(&rg);
    rg.running_m2(false);
    rg.pause("s1").unwrap_or_else(|e| panic!("{e:#}"));
    wait_for("asked", || rg.snapshot_awaited("m2"));
    let m = rg.machine("m2");
    let h = rg.machine_handler();
    // the same numbers never count as progress: the wait ends ~300 ms in, while the reports are still coming. If they
    // did count, nothing could end until the reports stopped, so this loop (1.5 s of them) would run out first.
    // Asserted by the loop breaking, not by its wall time: a loaded runner makes each request slower, never fewer.
    let t0 = Instant::now();
    let mut left = false;
    for _ in 0..30 {
        if rg.session("s1").state != "pausing" {
            left = true;
            break;
        }
        let _ = m.do_(&h, "POST", "/m/snapshot-progress", &progress(1));
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        left,
        "repeated numbers kept the wait going: still pausing after {:?} of reports",
        t0.elapsed()
    );
    rg.wait_action_end("s1", "failed")
        .unwrap_or_else(|e| panic!("{e:#}"));
    let s = rg.session("s1");
    assert!(
        s.snapshot_failed.contains("made no progress") && s.machine_id == "m2",
        "{s:?}"
    );
    assert!(
        !rg.snapshot_awaited("m2"),
        "still awaited after the wait ended"
    );
}

/// the snapshot's bytes arriving at the router are progress (a machine with no progress reports, or a slow network)
#[test]
fn streamed_bytes_keep_the_wait_going() {
    let rg = Rig::new();
    let done = rg.await_snapshot("m9");
    let (pr, mut pw) = std::io::pipe().unwrap_or_else(|e| panic!("{e}"));
    std::thread::spawn(move || {
        for _ in 0..20 {
            let _ = std::io::Write::write_all(&mut pw, b"x");
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    let r2 = rg.t.r.clone();
    std::thread::spawn(move || {
        let mut rd = crate::snapwait::MovedReader::new(pr, r2, "m9");
        let _ = std::io::copy(&mut rd, &mut std::io::sink());
    });
    // a byte every 100 ms for 2 s: counted, the quiet clock never grows much; not counted, it grows the whole 2 s
    let mut quiet_max = time::Duration::ZERO;
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(100));
        quiet_max = quiet_max.max(rg.snapshot_quiet("m9"));
    }
    assert!(
        quiet_max <= Duration::from_secs(1),
        "quiet for {quiet_max} while bytes arrived"
    );
    rg.snapshot_arrived("m9");
    rg.wait_snapshot("m9", done)
        .unwrap_or_else(|e| panic!("{e:#}"));
}

/// a machine that stops reporting during its snapshot (gone) ends the wait after SILENT_AFTER, not the stall window
#[test]
fn a_machine_gone_silent_during_its_snapshot() {
    let rg = Rig::with(|c| c.snapshot_stall = Duration::from_secs(60));
    let _dms = capture_dm(&rg);
    rg.running_m2(false); // its last report is fresh: it is asked
    // 1 s, not 0: the pause's own look at the last report (whole seconds past the limit) took a loaded box's
    // second-long hiccup for a machine silent before it was asked
    rg.silent_after_secs
        .store(1, std::sync::atomic::Ordering::SeqCst);
    let t0 = Instant::now();
    rg.pause("s1")
        .and_then(|()| rg.wait_action_end("s1", "failed"))
        .unwrap_or_else(|e| panic!("{e:#}"));
    assert!(
        t0.elapsed() <= Duration::from_secs(5),
        "took {:?}",
        t0.elapsed()
    );
    let s = rg.session("s1");
    assert!(
        s.snapshot_failed
            .contains("went silent during its snapshot"),
        "{s:?}"
    );
}

// ---- carry ---------------------------------------------------------------------------------------------------

/// a core that answers pulls and forwards with carry blobs (old = a core that predates them: no carry in its answers,
/// 404 on /carry/forward)
fn carry_core(old: bool) -> (TestServer, Arc<Mutex<Vec<Value>>>) {
    let calls: Arc<Mutex<Vec<Value>>> = Arc::default();
    let c = calls.clone();
    let srv = TestServer::handler(move |w, req| {
        let mut input: Value = serde_json::from_slice(&req.read_body(1 << 20)).unwrap_or(json!({}));
        input["path"] = json!(req.path);
        c.lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(input.clone());
        let doc = |w: &mut jarvis_nethttp::W, v: Value| {
            jarvis_nethttp::write_json(
                w,
                200,
                &json!({"payload": jarvis_go::marshal(&v), "sig": "s"}),
            );
        };
        let carry = input["carry"].as_str().unwrap_or("").to_string();
        match (req.path.as_str(), old) {
            ("/pull-secrets", true) => doc(w, json!({"kind": "secrets"})),
            ("/pull-secrets", false) => doc(
                w,
                json!({"kind": "secrets", "carry": format!("blob-after-pull-{carry}")}),
            ),
            ("/carry/forward", false) => doc(
                w,
                json!({"kind": "carry", "carry": format!("forwarded-{carry}")}),
            ),
            _ => jarvis_nethttp::not_found(w),
        }
    });
    (srv, calls)
}

fn cert_doc(machine: &str, pred: &str) -> Doc {
    Doc {
        payload: jarvis_go::marshal(
            &json!({"kind": "succession-cert", "predecessorId": pred, "machine": {"id": machine}}),
        ),
        sig: "s".into(),
    }
}

#[test]
fn the_router_keeps_and_forwards_the_carried_secrets() {
    let (core, calls) = carry_core(false);
    let t = new_test_router_with(|_| {}, Some(&core.url), Default::default());
    // m1's first pull: no blob yet; the answer's blob is kept for m1
    assert_eq!(
        t.carry_for_pull("m1", &cert_doc("m1", "")),
        "",
        "a blob before any pull"
    );
    let d = t
        .core
        .call(
            "/pull-secrets",
            &json!({"cert": cert_doc("m1", ""), "carry": ""}),
        )
        .unwrap_or_else(|e| panic!("{e:#}"));
    t.pulled("m1", &cert_doc("m1", ""), &d);
    assert_eq!(t.read_carry("m1"), "blob-after-pull-");
    // a resume: m2 certified as m1's successor → forwarded to m2, m1's dropped
    t.forward_carry("m1", &cert_doc("m2", "m1"), "m2");
    let f = calls
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .last()
        .cloned()
        .unwrap_or_default();
    assert!(
        f["path"] == "/carry/forward" && f["carry"] == "blob-after-pull-",
        "forward: {f}"
    );
    assert!(t.read_carry("m2") == "forwarded-blob-after-pull-" && t.read_carry("m1").is_empty());
    // m2's pull sends its own blob
    assert_eq!(
        t.carry_for_pull("m2", &cert_doc("m2", "m1")),
        "forwarded-blob-after-pull-"
    );
    // a successor whose forward didn't happen sends its predecessor's
    t.save_carry("m3", "m3-blob");
    assert_eq!(t.carry_for_pull("m4", &cert_doc("m4", "m3")), "m3-blob");
    // destroy: finish drops the blobs with the snapshots
    add_session(&t, "s1", "paused", "", false);
    t.st.do_(|d| {
        d.machines.insert("m2".into(), "s1".into());
    });
    t.finish("s1", |_| {});
    assert_eq!(t.read_carry("m2"), "", "the blob outlived the session");
}

#[test]
fn a_core_without_carried_secrets_changes_nothing() {
    let (core, _) = carry_core(true);
    let t = new_test_router_with(|_| {}, Some(&core.url), Default::default());
    let d = t
        .core
        .call(
            "/pull-secrets",
            &json!({"cert": cert_doc("m1", ""), "carry": ""}),
        )
        .unwrap_or_else(|e| panic!("{e:#}"));
    t.pulled("m1", &cert_doc("m1", ""), &d);
    assert_eq!(
        t.read_carry("m1"),
        "",
        "kept a blob from a core that has none"
    );
    t.save_carry("m1", "x");
    t.forward_carry("m1", &cert_doc("m2", "m1"), "m2"); // 404: ignored
    assert!(
        t.read_carry("m2").is_empty() && t.read_carry("m1") == "x",
        "a failed forward moved or dropped a blob"
    );
}

