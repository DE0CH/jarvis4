//! `time-machine <duration> [--until-gh-run OWNER/REPO:RUN_ID | --until-gh-sha OWNER/REPO:SHA]`
//! (jarvis4 docs/PLAN-fabric.md): the session waits frozen. On the fabric (gVisor) the router has the session's
//! sandbox frozen, RAM and processes included, until `<duration>` is up, the watched GitHub CI run/commit settles
//! (or fails fast), or anything arrives for the session first (a message, a wakeup or cron, a decision on an Inbox
//! request, an answer to a question, Deyao's Resume); then it goes on where it stopped and this command says why it
//! came back. It blocks the whole time, as any wait does: cancelled, it leaves the session running and nothing frozen.
//!
//! What frozen means: nothing in the session runs meanwhile (a local build does not advance: the time machine is for
//! waiting on something outside, such as CI), connections to the outside are reset at the thaw (another host, another
//! address), and the wall and monotonic clocks both jump by the time spent frozen. A session elsewhere than on the
//! fabric has no time machine (use schedule-wakeup).

use serde_json::{Value, json};
use std::process::ExitCode;
use std::time::{Duration, Instant};

pub const USAGE: &str = "usage: time-machine <duration> [--until-gh-run OWNER/REPO:RUN_ID | --until-gh-sha OWNER/REPO:SHA]
  e.g. time-machine 2h --until-gh-run DE0CH/aviary:12345678
       time-machine 2h --until-gh-sha DE0CH/jarvis4:abc1234
       time-machine 45m   (90s, 45m, 1.5h, 2d; at most 30d)
  The session waits frozen until the GitHub CI run/commit finishes (failing fast on any failed run), until <duration>
  is up, or until anything arrives for it first (a message, a wakeup or cron, a decision on an Inbox request, an
  answer to a question); then it goes on and this prints why. Frozen means frozen: nothing runs meanwhile, outside
  connections reset at the thaw, and the clocks jump. Only on the fabric (gVisor).";

/// Parsed CLI arguments.
#[derive(Debug, PartialEq, Eq)]
pub struct ParsedArgs {
    pub secs: u64,
    pub github: Option<Value>,
    pub github_label: Option<String>,
}

/// Parse `<duration> [--until-gh-run OWNER/REPO:RUN_ID | --until-gh-sha OWNER/REPO:SHA]`.
pub fn parse_args(args: &[String]) -> Result<ParsedArgs, String> {
    let mut duration: Option<&str> = None;
    let mut gh_run: Option<&str> = None;
    let mut gh_sha: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--until-gh-run" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| format!("--until-gh-run needs OWNER/REPO:RUN_ID\n{USAGE}"))?;
                gh_run = Some(v.as_str());
            }
            "--until-gh-sha" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| format!("--until-gh-sha needs OWNER/REPO:SHA\n{USAGE}"))?;
                gh_sha = Some(v.as_str());
            }
            s if s.starts_with('-') => {
                return Err(format!("unknown option {s:?}\n{USAGE}"));
            }
            s => {
                if duration.is_some() {
                    return Err(USAGE.into());
                }
                duration = Some(s);
            }
        }
        i += 1;
    }
    let d = duration.ok_or_else(|| USAGE.to_owned())?;
    let secs = crate::schedule::secs(d)
        .filter(|s| *s > 0)
        .ok_or_else(|| format!("bad duration {d:?}\n{USAGE}"))?;
    if gh_run.is_some() && gh_sha.is_some() {
        return Err(format!(
            "use either --until-gh-run or --until-gh-sha, not both\n{USAGE}"
        ));
    }
    let (github, github_label) = if let Some(spec) = gh_run {
        let (repo, id_str) = spec
            .rsplit_once(':')
            .ok_or_else(|| format!("bad --until-gh-run {spec:?} (want OWNER/REPO:RUN_ID)"))?;
        let run_id: u64 = id_str
            .parse()
            .ok()
            .filter(|&n| n > 0)
            .ok_or_else(|| format!("bad run id in --until-gh-run {spec:?}"))?;
        if !repo.contains('/') || repo.starts_with('/') || repo.ends_with('/') {
            return Err(format!(
                "bad repo in --until-gh-run {spec:?} (want OWNER/REPO:RUN_ID)"
            ));
        }
        (
            Some(json!({ "repo": repo, "runId": run_id })),
            Some(format!("GitHub CI {repo} run {run_id}")),
        )
    } else if let Some(spec) = gh_sha {
        let (repo, sha) = spec
            .rsplit_once(':')
            .ok_or_else(|| format!("bad --until-gh-sha {spec:?} (want OWNER/REPO:SHA)"))?;
        let sha = sha.trim();
        if sha.len() != 40 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "bad commit sha in --until-gh-sha {spec:?} (want full 40-char hex SHA, e.g. $(git rev-parse HEAD))"
            ));
        }
        if !repo.contains('/') || repo.starts_with('/') || repo.ends_with('/') {
            return Err(format!(
                "bad repo in --until-gh-sha {spec:?} (want OWNER/REPO:SHA)"
            ));
        }
        let short = &sha[..sha.len().min(8)];
        (
            Some(json!({ "repo": repo, "sha": sha })),
            Some(format!("GitHub CI {repo} ({short})")),
        )
    } else {
        (None, None)
    };
    Ok(ParsedArgs {
        secs,
        github,
        github_label,
    })
}

/// What the router's answer to a GET says: still waiting, or back and why.
#[derive(Debug, PartialEq, Eq)]
pub enum Wait {
    Frozen,
    Back(String),
}

/// The router's GET answer read (a reset connection or a half-thawed proxy answers nothing usable: still waiting).
#[must_use]
pub fn read_wait(body: &str) -> Wait {
    let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    match (v["frozen"].as_bool(), v["why"].as_str()) {
        (Some(false), Some(why)) if !why.is_empty() => Wait::Back(why.to_owned()),
        _ => Wait::Frozen,
    }
}

/// `2h 5m` from a duration.
#[must_use]
pub fn human(d: Duration) -> String {
    let s = d.as_secs();
    match (s / 86400, (s % 86400) / 3600, (s % 3600) / 60, s % 60) {
        (0, 0, 0, sec) => format!("{sec}s"),
        (0, 0, m, sec) => format!("{m}m {sec}s"),
        (0, h, m, _) => format!("{h}h {m}m"),
        (d, h, _, _) => format!("{d}d {h}h"),
    }
}

fn url() -> Result<String, String> {
    let base = std::env::var("JARVIS_URL").unwrap_or_default();
    if base.is_empty() {
        return Err("not a Jarvis 4 session (no JARVIS_URL): use a timer of your own".into());
    }
    Ok(format!("{}/api/time-machine", base.trim_end_matches('/')))
}

/// Outcome of inspecting `GET /api/time-machine` after a `POST /api/time-machine` whose connection was cut by the
/// freeze/thaw transition.
#[derive(Debug, PartialEq, Eq)]
pub enum PostRecovery {
    Frozen,
    Back(String),
    NotFrozen,
}

#[must_use]
pub fn classify_post_recovery(body: &str) -> PostRecovery {
    let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    match (v["frozen"].as_bool(), v["why"].as_str()) {
        (Some(true), _) => PostRecovery::Frozen,
        (Some(false), Some(why)) if !why.is_empty() => PostRecovery::Back(why.to_owned()),
        _ => PostRecovery::NotFrozen,
    }
}

/// # Errors
/// The arguments, or the router refusing the freeze.
pub fn run(args: &[String]) -> Result<ExitCode, String> {
    if args.first().is_some_and(|a| a == "-h" || a == "--help") {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let parsed = parse_args(args)?;
    let url = url()?;
    let mut body = json!({ "seconds": parsed.secs });
    if let Some(gh) = parsed.github {
        body["github"] = gh;
    }
    let t0 = Instant::now();
    // If the sandbox froze before the HTTP 202 reply finished traversing the proxy, POST fails on thaw with a
    // connection reset (or a non-JSON proxy error). Check GET /api/time-machine before treating it as an error so
    // `time-machine` exits 0 instead of 1 when the freeze actually succeeded.
    let post_res = crate::call("POST", &url, Some(&body));
    let mut confirmed_frozen = false;
    let mut post_err: Option<String> = None;
    match post_res {
        Ok(answer) => {
            let v: Value = serde_json::from_str(&answer).unwrap_or(Value::Null);
            if v["frozen"].as_bool() == Some(true) {
                confirmed_frozen = true;
            } else if let Some(err) = v["error"].as_str() {
                return Err(err.to_owned());
            } else {
                post_err = Some(answer);
            }
        }
        Err(e) => post_err = Some(e),
    }
    if !confirmed_frozen {
        for _ in 0..10 {
            if let Ok(get_body) = crate::call("GET", &url, None) {
                match classify_post_recovery(&get_body) {
                    PostRecovery::Frozen => {
                        confirmed_frozen = true;
                        break;
                    }
                    PostRecovery::Back(why) => {
                        println!("Back after {}: {why}.", human(t0.elapsed()));
                        return Ok(ExitCode::SUCCESS);
                    }
                    PostRecovery::NotFrozen => {}
                }
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    }
    if !confirmed_frozen {
        return Err(post_err.unwrap_or_else(|| "time-machine freeze did not take effect".into()));
    }
    match parsed.github_label {
        Some(lbl) => eprintln!(
            "In the time machine for up to {} (or until {lbl} settles); anything that arrives for the session ends it sooner.",
            human(Duration::from_secs(parsed.secs))
        ),
        None => eprintln!(
            "In the time machine for up to {}; anything that arrives for the session ends it sooner.",
            human(Duration::from_secs(parsed.secs))
        ),
    }
    loop {
        // frozen with the sandbox in between; a call cut by the thaw is asked again
        std::thread::sleep(Duration::from_secs(2));
        if let Ok(body) = crate::call("GET", &url, None)
            && let Wait::Back(why) = read_wait(&body)
        {
            println!("Back after {}: {why}.", human(t0.elapsed()));
            return Ok(ExitCode::SUCCESS);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn parses_duration_and_optional_github_conditions() {
        let a = parse_args(&s(&["45m"])).unwrap();
        assert_eq!(a.secs, 2700);
        assert!(a.github.is_none());

        let b = parse_args(&s(&["2h", "--until-gh-run", "DE0CH/aviary:46590125347"])).unwrap();
        assert_eq!(b.secs, 7200);
        assert_eq!(
            b.github,
            Some(json!({"repo": "DE0CH/aviary", "runId": 46590125347u64}))
        );

        let full_sha = "abc1234def56789012345678901234567890abcd";
        let c = parse_args(&s(&[
            "--until-gh-sha",
            &format!("DE0CH/jarvis4:{full_sha}"),
            "1h",
        ]))
        .unwrap();
        assert_eq!(c.secs, 3600);
        assert_eq!(
            c.github,
            Some(json!({"repo": "DE0CH/jarvis4", "sha": full_sha}))
        );

        assert!(
            parse_args(&s(&[
                "1h",
                "--until-gh-run",
                "bad",
                "--until-gh-sha",
                &format!("DE0CH/a:{full_sha}")
            ]))
            .is_err()
        );
        assert!(parse_args(&s(&["1h", "--until-gh-run", "DE0CH/aviary:0"])).is_err());
        assert!(parse_args(&s(&["1h", "--until-gh-sha", "DE0CH/aviary:abc1234"])).is_err());
        assert!(parse_args(&s(&["1h", "--until-gh-sha", "DE0CH/aviary:nothex!"])).is_err());
    }

    #[test]
    fn it_is_back_only_once_the_router_says_why() {
        assert_eq!(read_wait(r#"{"frozen":true,"since":"x"}"#), Wait::Frozen);
        assert_eq!(
            read_wait(r#"{"frozen":false,"why":"the time","back":"t"}"#),
            Wait::Back("the time".into())
        );
        // not frozen yet, with no why: not back (the freeze was asked a moment ago)
        assert_eq!(read_wait(r#"{"frozen":false}"#), Wait::Frozen);
        // a cut connection or a proxy answering garbage while the sandbox thaws
        assert_eq!(read_wait(""), Wait::Frozen);
        assert_eq!(read_wait("<html>"), Wait::Frozen);
    }

    #[test]
    fn post_recovery_distinguishes_frozen_back_and_not_frozen() {
        assert_eq!(
            classify_post_recovery(r#"{"frozen":true,"since":"x"}"#),
            PostRecovery::Frozen
        );
        assert_eq!(
            classify_post_recovery(r#"{"frozen":false,"why":"the time","back":"t"}"#),
            PostRecovery::Back("the time".into())
        );
        assert_eq!(
            classify_post_recovery(r#"{"frozen":false}"#),
            PostRecovery::NotFrozen
        );
        assert_eq!(classify_post_recovery("bad json"), PostRecovery::NotFrozen);
    }

    #[test]
    fn durations_read_as_people_do() {
        assert_eq!(human(Duration::from_secs(42)), "42s");
        assert_eq!(human(Duration::from_secs(125)), "2m 5s");
        assert_eq!(human(Duration::from_secs(7500)), "2h 5m");
        assert_eq!(human(Duration::from_secs(90000)), "1d 1h");
    }
}
