//! rcwatch_test.go, autoaccept_test.go, livesync, and interrupt delivery tests.

use super::testutil::*;
use crate::autoaccept::*;
use crate::livesync::LiveSyncer;
use crate::rcwatch::*;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn at(t0: Instant, m: f64) -> Instant {
    t0 + Duration::from_secs_f64(m * 60.0)
}

/// read_host: prefers the Remote Control host's registry entry.
#[test]
fn read_host_entry() {
    let e = TestEnv::new();
    let d = e.root.join("sessions");
    std::fs::create_dir_all(&d).unwrap();
    *CLAUDE_SESSIONS.write().unwrap() = Some(d.clone());
    std::fs::write(
        d.join("a.json"),
        r#"{"pid":10,"sessionId":"c1","status":"busy","startedAt":1}"#,
    )
    .unwrap();
    std::fs::write(
        d.join("b.json"),
        r#"{"pid":11,"sessionId":"c2","status":"idle","startedAt":2,"bridgeSessionId":"session_x"}"#,
    )
    .unwrap();
    let h = read_host();
    assert!(
        h.ok && h.status == "idle" && h.pid == 11 && h.bridge == "session_x",
        "{h:?}"
    );
}

/// supervisor-normal's live sync keeps what it sent in a file, so supervisor-core's teardown sends only what changed
#[test]
fn live_sent_across_processes() {
    let e = TestEnv::new();
    let f = e.root.join("a.jsonl");
    std::fs::write(&f, "{}\n").unwrap();
    let state = e.root.join("live-sent.json");
    let sent: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(vec![]));
    let mk = |s: Arc<Mutex<Vec<String>>>| -> crate::livesync::SendFnPub {
        Box::new(move |name: &str, _b: &[u8]| {
            s.lock().unwrap().push(name.into());
            Ok(())
        })
    };
    let normal = LiveSyncer::new(mk(sent.clone()), Some(state.clone()), Default::default());
    assert_eq!(normal.pass(std::slice::from_ref(&f)), 1, "normal");
    let saved = crate::gojson::unmarshal(&std::fs::read(&state).unwrap()).unwrap();
    let core = LiveSyncer::new(mk(sent.clone()), Some(state.clone()), saved);
    assert_eq!(
        core.pass(std::slice::from_ref(&f)),
        0,
        "the teardown sent unchanged transcripts again"
    );
    let later = std::time::SystemTime::now() + Duration::from_secs(60);
    std::fs::File::options()
        .write(true)
        .open(&f)
        .unwrap()
        .set_modified(later)
        .unwrap();
    assert_eq!(
        core.pass(std::slice::from_ref(&f)),
        1,
        "the teardown didn't send the changed transcript"
    );
    assert_eq!(
        normal.pass(std::slice::from_ref(&f)),
        0,
        "supervisor-normal sent again what supervisor-core's round sent"
    );
}

/// only an outage that outlasts 3 min, seen between turns, is revived, and again only after 10 min
#[test]
fn rc_step_rules() {
    let t0 = Instant::now();
    let a = |m: f64| at(t0, m);
    let look = |up: bool, bridge: &str, server: &str, idle: bool| RcLook {
        host_up: up,
        bridge: bridge.into(),
        server: server.into(),
        idle,
    };
    let up = look(true, "session_a", "connected", true);
    let gone = look(true, "session_a", "disconnected", true);
    let off = look(true, "", "", true);
    let mut c = RcClock::default();
    for (m, l) in [&up, &gone, &gone, &gone].iter().enumerate() {
        assert!(!rc_step(&mut c, l, a(m as f64)), "revived at {m} min");
    }
    assert!(
        rc_step(&mut c, &gone, a(4.0)),
        "down 3 min between turns: not revived"
    );
    assert!(
        !rc_step(&mut c, &gone, a(5.0)) && !rc_step(&mut c, &gone, a(13.5)),
        "revived again before the retry wait"
    );
    assert!(
        rc_step(&mut c, &gone, a(14.5)),
        "still down after the retry wait: not revived again"
    );
    let mut c = RcClock::default();
    let mut busy = off.clone();
    busy.idle = false;
    for (m, l) in [&off, &busy, &busy, &busy, &busy].iter().enumerate() {
        assert!(
            !rc_step(&mut c, l, a(m as f64)),
            "revived in a turn at {m} min"
        );
    }
    assert!(
        rc_step(&mut c, &off, a(5.0)),
        "Remote Control off on the host, turn over: not revived"
    );
    for l in [RcLook::default(), look(true, "session_a", "", true)] {
        let mut c = RcClock::default();
        for m in 0..20 {
            assert!(!rc_step(&mut c, &l, a(m as f64)), "{l:?} revived");
        }
    }
    let mut c = RcClock::default();
    for (m, l) in [&gone, &gone, &up, &gone, &gone, &gone].iter().enumerate() {
        assert!(
            !rc_step(&mut c, l, a(m as f64)),
            "revived at {m} min after the blip"
        );
    }
}

/// the menu as Claude Code 2.1.310 draws it, under a conversation that quotes the same words
const RC_MENU_ON: &str = "❯ Disconnect this session, please
● Done.
▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔
   Remote Control
   This session is available in the Claude mobile app and at https://claude.ai/code/session_x.
     Disconnect this session
     Show QR code   Scan with your phone to open this session
   ❯ Continue
   Enter to select · Esc to continue";

/// the menu of a host with Remote Control off (2.1.310)
const RC_MENU_OFF: &str = "❯ /remote-control
  ⎿  Remote Control disconnected.
────────────────────────────────────────
 Remote Control
   Take this session with you and pick up right where you left off on any device.
   /remote-control.
   ❯ 1. Enable Remote Control  Opens a secure connection to claude.ai.
     2. Never mind             You can always enable it later with /remote-control.";

#[test]
fn rc_menu() {
    let m = open_menu(RC_MENU_ON);
    assert_eq!(menu_distance(&m, RC_DISCONNECT_TEXT), Some(-2));
    let off = open_menu(RC_MENU_OFF);
    assert_eq!(
        menu_distance(&off, crate::claudelogin::RC_ENABLE_TEXT),
        Some(0)
    );
    assert!(
        open_menu("❯ Disconnect this session\n").is_empty()
            && open_menu("Remote Control\n❯ Disconnect this session\n").is_empty()
    );
    assert_eq!(
        menu_distance(&m, crate::claudelogin::RC_ENABLE_TEXT),
        None,
        "a choice the menu lacks was found"
    );
}

/// the menu with its cursor one choice higher
fn cursor_up(menu: &str) -> String {
    let mut ls: Vec<String> = menu.split('\n').map(String::from).collect();
    for i in 1..ls.len() {
        if ls[i].starts_with("   ❯ ") && ls[i - 1].starts_with("     ") {
            let cur = format!("     {}", &ls[i]["   ❯ ".len()..]);
            let prev = format!("   ❯ {}", &ls[i - 1][5..]);
            ls[i] = cur;
            ls[i - 1] = prev;
            break;
        }
    }
    ls.join("\n")
}

/// reviving as Claude Code 2.1.310 does it: a held entry is disconnected (two lines up in its menu), and the next
/// /remote-control enables at once; a host with Remote Control off gets the Enable menu
#[test]
fn revive_remote_control_types_the_menu() {
    for (held, want) in [
        (
            "session_old",
            "-l /remote-control|Enter|Up|Up|Enter|-l /remote-control|Enter",
        ),
        ("", "-l /remote-control|Enter|Enter"),
    ] {
        let e = TestEnv::new();
        let sess = e.home.join(".claude/sessions");
        std::fs::create_dir_all(&sess).unwrap();
        crate::rcwatch::RC_STEP_WAIT_MS.store(2000, std::sync::atomic::Ordering::SeqCst);
        crate::claudelogin::RC_UP_WAIT_MS.store(2000, std::sync::atomic::Ordering::SeqCst);
        let reg = {
            let sess = sess.clone();
            move |bridge: &str| {
                let b = serde_json::json!({"status": "idle", "pid": std::process::id(), "bridgeSessionId": bridge});
                std::fs::write(sess.join("1.json"), b.to_string()).unwrap();
            }
        };
        reg(held);
        #[derive(Default)]
        struct St {
            pane: String,
            typed: bool,
            just_off: bool,
            keys: Vec<String>,
        }
        let st = Arc::new(Mutex::new(St {
            pane: "❯ ".into(),
            ..Default::default()
        }));
        let s1 = st.clone();
        *crate::claudelogin::TEST_PANE.lock().unwrap() =
            Some(Arc::new(move || s1.lock().unwrap().pane.clone()));
        let s2 = st.clone();
        let reg2 = reg.clone();
        *crate::claudelogin::TEST_KEYS.lock().unwrap() = Some(Arc::new(move |a: &[&str]| {
            let mut s = s2.lock().unwrap();
            let k = a.join(" ");
            s.keys.push(k.clone());
            let m = open_menu(&s.pane);
            if k == "-l /remote-control" {
                s.typed = true;
            } else if k == "Up" {
                s.pane = cursor_up(&s.pane);
            } else if k == "Enter" && s.typed && s.just_off {
                s.typed = false;
                s.pane = "❯ ".into();
                reg2("session_new");
            } else if k == "Enter" && s.typed {
                s.typed = false;
                s.pane = if crate::claudelogin::live_bridge().is_empty() {
                    RC_MENU_OFF.into()
                } else {
                    RC_MENU_ON.into()
                };
            } else if k == "Enter" {
                if menu_distance(&m, RC_DISCONNECT_TEXT) == Some(0) {
                    reg2("");
                    s.just_off = true;
                } else if menu_distance(&m, crate::claudelogin::RC_ENABLE_TEXT) == Some(0) {
                    reg2("session_new");
                }
                s.pane = "❯ ".into();
            }
            Ok(())
        }));
        let h = held.to_string();
        let t = std::thread::spawn(move || revive_remote_control(&h));
        let start = Instant::now();
        while !t.is_finished() {
            assert!(start.elapsed() < Duration::from_secs(20), "revive hung");
            std::thread::sleep(Duration::from_millis(50));
        }
        let got = st.lock().unwrap().keys.join("|");
        assert_eq!(got, want, "held {held:?}");
        assert_eq!(crate::claudelogin::live_bridge(), "session_new");
        drop(e);
    }
}

fn dialog_pane() -> String {
    std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/tests/testdata/permission-dialog.txt"
    ))
    .unwrap()
}

#[test]
fn permission_dialog_found() {
    let (ok, what) = permission_dialog(&dialog_pane());
    assert!(
        ok && what.starts_with("Bash command")
            && what.contains("touch made-by-test.txt")
            && what.ends_with("Do you want to proceed?"),
        "{ok} {what:?}"
    );
}

#[test]
fn permission_dialog_others_left_alone() {
    let pane = dialog_pane();
    let moved = pane
        .replacen("❯ 1. Yes", "  1. Yes", 1)
        .replacen("  4. No", "❯ 4. No", 1);
    let quoted = format!("{pane}\n● done\n\n────\n❯ \n────\n  ⏵⏵ bypass permissions on\n");
    for (name, s) in [
        ("trust", " Quick safety check: Is this a project you created or one you trust?\n ❯ No, exit\n   Yes, I trust this folder\n\n Enter to confirm · Esc to cancel\n".to_string()),
        ("moved", moved),
        ("apikey", " Do you want to use this API key?\n ❯ 1. Yes\n   2. No (recommended)\n\n Enter to confirm · Esc to cancel\n".to_string()),
        ("plan", " Would you like to proceed?\n ❯ 1. Yes, and auto-accept edits\n   2. Yes, and manually approve edits\n Esc to cancel\n".to_string()),
        ("quoted", quoted),
        ("empty", String::new()),
    ] {
        assert!(!permission_dialog(&s).0, "{name}: taken for a tool permission dialog");
    }
}

#[test]
fn permission_dialog_other_tools() {
    for q in [
        "Do you want to make this edit to main.go?",
        "Do you want to create notes.md?",
        "Do you want to allow Claude to fetch this content?",
    ] {
        let s = format!(
            " Edit file\n {q}\n ❯ 1. Yes\n   2. Yes, allow all edits during this session\n   3. No\n\n Esc to cancel · Tab to amend\n"
        );
        assert!(permission_dialog(&s).0, "{q}: not found");
    }
}

#[test]
fn accept_step_only_in_bypass_and_at_most_twice() {
    let pane = dialog_pane();
    let mut s = AcceptState::default();
    assert!(
        !accept_step(&mut s, "auto", &pane).0,
        "pressed in auto mode"
    );
    for (i, want) in [true, true, false, false].iter().enumerate() {
        assert_eq!(
            accept_step(&mut s, "bypass", &pane).0,
            *want,
            "look {i} on the same dialog"
        );
    }
    assert!(
        !accept_step(&mut s, "bypass", "❯ \n").0,
        "pressed with no dialog"
    );
    assert!(
        accept_step(&mut s, "bypass", &pane).0,
        "the next dialog (same text, after it had gone) not pressed"
    );
}
