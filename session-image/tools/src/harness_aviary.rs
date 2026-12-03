//! Launcher for a session whose harness is `aviary` (`SESSION_HARNESS=aviary`), exec'd via `/usr/local/bin/harness-aviary.sh`
//! (symlinked to `jarvis-tools`). Runs the session's sandbox in DE0CH/aviary's own sandbox image (`ghcr.io/de0ch/hermit-sandbox`,
//! shared with YYC AI) behind `aviary-gateway`, restores and syncs the `antigravity-auth` OAuth token for Gemini 4 Neon, and keeps
//! Jarvis 4's status shim, transcript mirror, tunnel, first prompt, inbox and one-shot watcher running.

use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const TAG: &str = "[aviary]";
const HOME: &str = "/home/claude";
const GW: &str = "http://127.0.0.1:3128";
const TMUX_SESSION: &str = "claude";
const DEFAULT_MODEL: &str = "aviary/gemini-4-neon";

fn say(msg: &str) {
    println!("{TAG} {msg}");
    let _ = std::io::stdout().flush();
}

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_default()
}

fn env_or(k: &str, default: &str) -> String {
    let v = env(k);
    if v.is_empty() { default.to_string() } else { v }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn local_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(3))
        .try_proxy_from_env(false)
        .build()
}

fn gw_state(agent: &ureq::Agent) -> Option<Value> {
    let text = agent
        .get(&format!("{GW}/jarvis/state"))
        .call()
        .ok()?
        .into_string()
        .ok()?;
    serde_json::from_str(&text).ok()
}

/// Extract `sha256:<digest>` from `FLY_IMAGE_REF`, else the 64-zero placeholder.
pub fn image_digest_from_ref(image_ref: &str) -> String {
    if let Some((_, d)) = image_ref.rsplit_once("@sha256:")
        && !d.is_empty()
    {
        return format!("sha256:{d}");
    }
    format!("sha256:{}", "0".repeat(64))
}

fn write_atomic(path: &Path, content: &str) -> std::io::Result<()> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p)?;
    }
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    fs::write(&tmp, content)?;
    fs::rename(&tmp, path)
}

/// Build the status shim entry for `~/.claude/sessions/aviary.json`, returning `None` when the gateway is not ready.
pub fn shim_entry(
    state: &Value,
    prev: &Value,
    machine: &str,
    label: &str,
    pid: u32,
    now: u64,
) -> Option<Value> {
    if !state.get("ready").and_then(Value::as_bool).unwrap_or(false) {
        return None;
    }
    let status = state
        .get("status")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if state.get("busy").and_then(Value::as_bool).unwrap_or(false) {
                "busy"
            } else {
                "idle"
            }
        });
    let prev_status = prev.get("status").and_then(Value::as_str).unwrap_or("");
    let changed = prev_status != status;
    let prev_name = prev.get("name").and_then(Value::as_str).unwrap_or("");
    let name = if label.is_empty() { prev_name } else { label };
    let session_id = state
        .get("conversationId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("aviary");
    let status_updated_at = if changed {
        now
    } else {
        prev.get("statusUpdatedAt")
            .and_then(Value::as_u64)
            .unwrap_or(now)
    };
    let last_activity_ms = if changed && status == "busy" {
        now
    } else {
        prev.get("lastActivityMs")
            .and_then(Value::as_u64)
            .unwrap_or(now)
    };
    let started_at = prev.get("startedAt").and_then(Value::as_u64).unwrap_or(now);
    let bg_tasks = state
        .get("backgroundTasks")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .max(u64::from(status == "shell"));
    Some(json!({
        "pid": pid,
        "sessionId": session_id,
        "name": name,
        "nameSource": "harness",
        "harness": "aviary",
        "status": status,
        "bgTasks": bg_tasks,
        "statusUpdatedAt": status_updated_at,
        "lastActivityMs": last_activity_ms,
        "startedAt": started_at,
        "bridgeSessionId": format!("aviary:{machine}"),
    }))
}

/// Compact `ai-title` JSONL line matching what Jarvis's status reader greps for.
pub fn title_line(title: &str, session_id: &str) -> Option<String> {
    let trimmed = title.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(format!(
        "{}\n",
        json!({"type": "ai-title", "aiTitle": trimmed, "sessionId": session_id})
    ))
}

/// Run a child command, teeing merged stdout+stderr to `log_file` and printing `[aviary-<name>] <line>` to stdout.
fn run_logged(name: &str, log_file: &Path, mut cmd: Command) -> i32 {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            say(&format!("{name} failed to start: {e}"));
            return 127;
        }
    };
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let tag = format!("[aviary-{name}]");
    let pump = |reader: Box<dyn std::io::Read + Send>, log_path: PathBuf, tag: String| {
        thread::spawn(move || {
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log_path)
                .ok();
            let br = BufReader::new(reader);
            for line in br.lines().map_while(Result::ok) {
                if let Some(ref mut file) = f {
                    let _ = writeln!(file, "{line}");
                }
                println!("{tag} {line}");
                let _ = std::io::stdout().flush();
            }
        })
    };
    let t1 = stdout.map(|r| pump(Box::new(r), log_file.to_path_buf(), tag.clone()));
    let t2 = stderr.map(|r| pump(Box::new(r), log_file.to_path_buf(), tag));
    let code = child.wait().ok().and_then(|s| s.code()).unwrap_or(1);
    if let Some(t) = t1 {
        let _ = t.join();
    }
    if let Some(t) = t2 {
        let _ = t.join();
    }
    code
}

fn fetch_sandbox_and_home() {
    loop {
        let out = Command::new("sudo")
            .args(["-n", "/usr/local/bin/aviary-sandbox", "--fetch"])
            .stdin(Stdio::null())
            .stderr(Stdio::inherit())
            .output();
        if let Ok(o) = out
            && o.status.success()
        {
            let img = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let home_ok = !img.is_empty()
                && Command::new("/usr/local/bin/aviary-home")
                    .args([HOME, &format!("{img}/home/sandbox")])
                    .stdin(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success());
            if home_ok {
                return;
            }
        }
        say(
            "the sandbox image or the home's links failed (above); the sandbox cannot start without them: again in 15 s",
        );
        thread::sleep(Duration::from_secs(15));
    }
}

fn spawn_gateway(a_dir: PathBuf, boot: PathBuf, machine: String, image: String, model: String) {
    if env("AVIARY_GW_ACCESS_ID").is_empty() || env("AVIARY_GW_ACCESS_SECRET").is_empty() {
        say("no AVIARY_GW_ACCESS_* in the secrets (store aviary-gw): the gateway cannot start");
        return;
    }
    let gw_url = env_or("AVIARY_GW_URL", "https://chat-gw.deyaochen.com");
    let log_file = a_dir.join("gateway.out");
    thread::spawn(move || {
        loop {
            let mut cmd = Command::new("/usr/local/bin/aviary-gateway");
            cmd.env("POD_NAME", &machine)
                .env("AVIARY_GW_URL", &gw_url)
                .env("AVIARY_BOOT_FILE", &boot)
                .env("AVIARY_IMAGE", &image)
                .env("SESSION_MODEL", &model);
            let rc = run_logged("gateway", &log_file, cmd);
            say(&format!("gateway exited ({rc}); restarting in 2 s"));
            thread::sleep(Duration::from_secs(2));
        }
    });
}

fn spawn_tunnel(a_dir: PathBuf, machine: String) {
    if env("CF_ACCESS_CLIENT_ID").is_empty() || env("CF_ACCESS_CLIENT_SECRET").is_empty() {
        say("no CF_ACCESS_* in the secrets (store tunnel): the session's pages are not published");
        return;
    }
    let port = env_or("AVIARY_PAGE_PORT", "8899");
    say(&format!(
        "session pages: https://{machine}-s.deyaochen.com/ <- 127.0.0.1:{port}"
    ));
    let log_file = a_dir.join("tunnel.out");
    thread::spawn(move || {
        loop {
            let out = OpenOptions::new().create(true).append(true).open(&log_file);
            if let Ok(f) = out {
                let err = f.try_clone().ok();
                let mut cmd = Command::new("node");
                cmd.arg("/usr/local/lib/cf-tunnel-agent.js")
                    .env("TUNNEL_ID", &machine)
                    .env("TUNNEL_TARGET", format!("http://127.0.0.1:{port}"))
                    .stdin(Stdio::null())
                    .stdout(Stdio::from(f));
                if let Some(e) = err {
                    cmd.stderr(Stdio::from(e));
                }
                let _ = cmd.status();
            }
            thread::sleep(Duration::from_secs(3));
        }
    });
}

fn spawn_supervisor(a_dir: PathBuf, state_dir: PathBuf, boot: PathBuf, wd: String) {
    let log_file = a_dir.join("supervisor.out");
    thread::spawn(move || {
        let mut n = 0u64;
        while !fs::metadata(&boot).is_ok_and(|m| m.len() > 0) {
            n += 1;
            if n == 120 {
                say(&format!(
                    "the sandbox has not booted after 2 min; still waiting (see {})",
                    a_dir.join("gateway.out").display()
                ));
            }
            thread::sleep(Duration::from_secs(1));
        }
        if n >= 120 {
            say("the sandbox booted");
        }
        let one_shot_done = state_dir.join(".one-shot-done");
        while !one_shot_done.exists() {
            let mut cmd = Command::new("sudo");
            cmd.args(["-n", "/usr/local/bin/aviary-sandbox"])
                .arg(&boot)
                .arg(&wd);
            let rc = run_logged("supervisor", &log_file, cmd);
            say(&format!(
                "supervisor-keeper exited ({rc}); restarting in 3 s"
            ));
            thread::sleep(Duration::from_secs(3));
        }
    });
}

fn spawn_token_sync() {
    if env("ANTIGRAVITY_TOKEN").trim().is_empty() {
        return;
    }
    thread::spawn(|| {
        loop {
            thread::sleep(Duration::from_secs(60));
            crate::antigravity::sync_token();
        }
    });
}

fn spawn_shim(state_dir: PathBuf, mirror: PathBuf, machine: String, label: String, my_pid: u32) {
    thread::spawn(move || {
        let agent = local_agent();
        let shim_path = state_dir.join("sessions/aviary.json");
        let title_path = mirror.join("aviary-title.jsonl");
        loop {
            if let Some(st) = gw_state(&agent) {
                let prev = fs::read_to_string(&shim_path)
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_else(|| json!({}));
                if let Some(entry) = shim_entry(&st, &prev, &machine, &label, my_pid, now_ms()) {
                    if entry != prev {
                        let _ = write_atomic(&shim_path, &entry.to_string());
                    }
                    if let Some(title) = st.get("title").and_then(Value::as_str)
                        && let Some(sid) = entry.get("sessionId").and_then(Value::as_str)
                        && let Some(line) = title_line(title, sid)
                        && fs::read_to_string(&title_path).ok().as_deref() != Some(line.as_str())
                    {
                        let _ = write_atomic(&title_path, &line);
                    }
                }
            }
            thread::sleep(Duration::from_secs(3));
        }
    });
}

fn keeper_pid() -> Option<String> {
    for args in [
        &["-o", "-x", "supervisor-kee"][..],
        &["-o", "-f", "^/usr/local/bin/supervisor-keeper$"][..],
    ] {
        if let Ok(o) = Command::new("pgrep").args(args).output()
            && o.status.success()
        {
            let pid = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if !pid.is_empty() {
                return Some(pid);
            }
        }
    }
    None
}

fn spawn_mirror(a_dir: PathBuf, mirror: PathBuf) {
    let _ = fs::create_dir_all(&mirror);
    let err_log = a_dir.join("mirror.err");
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_secs(30));
            let Some(pid) = keeper_pid() else {
                continue;
            };
            let copy_cmd = r#"
for f in /home/sandbox/.claude/projects/-workspace/*.jsonl; do
  [ -f "$f" ] || continue
  d="$1/$(basename "$f")"
  if [ ! -f "$d" ] || [ "$f" -nt "$d" ]; then cp "$f" "$d.tmp" && mv "$d.tmp" "$d"; fi
done
for dir in /home/sandbox/.gemini/antigravity-cli/brain/*/.system_generated/logs; do
  [ -d "$dir" ] || continue
  f="$dir/transcript_full.jsonl"
  [ -f "$f" ] || f="$dir/transcript.jsonl"
  [ -f "$f" ] || continue
  cid="$(basename "$(dirname "$(dirname "$dir")")")"
  d="$1/antigravity-$cid.jsonl"
  if [ ! -f "$d" ] || [ "$f" -nt "$d" ]; then cp "$f" "$d.tmp" && mv "$d.tmp" "$d"; fi
done
"#;
            let err = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&err_log)
                .ok();
            let mut cmd = Command::new("sudo");
            cmd.args([
                "-n",
                "nsenter",
                "--target",
                &pid,
                "--mount",
                "--root",
                "--wd=/",
                "--setuid",
                "1000",
                "--setgid",
                "1000",
                "sh",
                "-c",
                copy_cmd,
                "_",
                "/run/jarvis-transcripts",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null());
            if let Some(e) = err {
                cmd.stderr(Stdio::from(e));
            }
            let _ = cmd.status();
        }
    });
}

fn spawn_first_prompt(a_dir: PathBuf, state_dir: PathBuf, machine: String) {
    let prompt = env("SESSION_PROMPT");
    let attachments = env("SESSION_ATTACHMENTS_JSON");
    if prompt.is_empty() && attachments.is_empty() {
        return;
    }
    let marker = state_dir.join(".first-prompt-sent");
    if marker.exists() {
        return;
    }
    thread::spawn(move || {
        let agent = local_agent();
        while !gw_state(&agent)
            .and_then(|v| v.get("ready").and_then(Value::as_bool))
            .unwrap_or(false)
        {
            thread::sleep(Duration::from_secs(2));
        }
        let f = state_dir.join("first-prompt.txt");
        let imgf = state_dir.join("first-prompt-images.txt");
        if !attachments.is_empty() {
            let _ = Command::new("/usr/local/bin/session-attachments")
                .arg(&f)
                .arg(&imgf)
                .status();
            let _ = fs::set_permissions(&f, fs::Permissions::from_mode(0o600));
            let _ = fs::set_permissions(&imgf, fs::Permissions::from_mode(0o600));
        } else {
            let _ = fs::write(&f, &prompt);
            let _ = fs::set_permissions(&f, fs::Permissions::from_mode(0o600));
            let _ = fs::write(&imgf, "");
            let _ = fs::set_permissions(&imgf, fs::Permissions::from_mode(0o600));
        }
        let f_len = fs::metadata(&f).map(|m| m.len()).unwrap_or(0);
        let img_len = fs::metadata(&imgf).map(|m| m.len()).unwrap_or(0);
        if f_len == 0 && img_len == 0 {
            say("first prompt NOT sent (nothing to send)");
            return;
        }
        if f_len == 0 {
            let _ = fs::write(&f, "See the attached image(s).");
        }
        let out_log = a_dir.join("inbox.out");
        let send_id = format!("first-prompt-{machine}");
        let mut tries = 0u64;
        loop {
            let ok = fs::File::open(&f).ok().is_some_and(|stdin| {
                let mut cmd = Command::new("/usr/local/bin/harness-send");
                cmd.arg("--images")
                    .arg(&imgf)
                    .env("HARNESS_SEND_ID", &send_id)
                    .stdin(Stdio::from(stdin));
                if let Ok(log) = OpenOptions::new().create(true).append(true).open(&out_log) {
                    if let Ok(err) = log.try_clone() {
                        cmd.stderr(Stdio::from(err));
                    }
                    cmd.stdout(Stdio::from(log));
                }
                cmd.status().is_ok_and(|s| s.success())
            });
            if ok {
                break;
            }
            tries += 1;
            if tries == 30 {
                say(&format!(
                    "first prompt not sent after 30 tries; still trying (see {})",
                    out_log.display()
                ));
            }
            thread::sleep(Duration::from_secs(10));
        }
        let _ = fs::write(&marker, "");
        let final_len = fs::metadata(&f).map(|m| m.len()).unwrap_or(0);
        say(&format!("first prompt sent ({final_len} bytes)"));
    });
}

fn spawn_inbox(a_dir: PathBuf, state_dir: PathBuf) {
    let inbox = state_dir.join("harness-inbox");
    let failed = inbox.join("failed");
    let _ = fs::create_dir_all(&failed);
    let err_log = a_dir.join("inbox.err");
    thread::spawn(move || {
        loop {
            let mut files: Vec<PathBuf> = fs::read_dir(&inbox)
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("txt"))
                .collect();
            files.sort();
            for f in files {
                let name = f.file_name().and_then(|n| n.to_str()).unwrap_or("msg.txt");
                let stem = f.file_stem().and_then(|n| n.to_str()).unwrap_or("msg");
                let tries_path = PathBuf::from(format!("{}.tries", f.display()));
                let rc = fs::File::open(&f)
                    .ok()
                    .and_then(|stdin| {
                        let mut cmd = Command::new("/usr/local/bin/harness-send");
                        cmd.env("HARNESS_SEND_ID", stem)
                            .stdin(Stdio::from(stdin))
                            .stdout(Stdio::null());
                        if let Ok(log) = OpenOptions::new().create(true).append(true).open(&err_log)
                        {
                            cmd.stderr(Stdio::from(log));
                        }
                        cmd.status().ok()?.code()
                    })
                    .unwrap_or(1);
                if rc == 0 {
                    let _ = fs::remove_file(&f);
                    let _ = fs::remove_file(&tries_path);
                    say(&format!("delivered a queued prompt ({name})"));
                } else if rc == 75 {
                    break;
                } else {
                    let tries = fs::read_to_string(&tries_path)
                        .ok()
                        .and_then(|s| s.trim().parse::<u64>().ok())
                        .unwrap_or(0)
                        + 1;
                    let _ = fs::write(&tries_path, format!("{tries}\n"));
                    if tries >= 20 {
                        let _ = fs::rename(&f, failed.join(name));
                        let _ = fs::remove_file(&tries_path);
                        say(&format!("gave up on a queued prompt ({name})"));
                    }
                    break;
                }
            }
            thread::sleep(Duration::from_secs(3));
        }
    });
}

fn spawn_one_shot(state_dir: PathBuf) {
    if env("SESSION_ONE_SHOT") != "1" {
        return;
    }
    let marker = state_dir.join(".one-shot-done");
    if marker.exists() {
        return;
    }
    thread::spawn(move || {
        let sent = state_dir.join(".first-prompt-sent");
        while !sent.exists() {
            thread::sleep(Duration::from_secs(5));
        }
        let sent_ms = fs::metadata(&sent)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() * 1000)
            .unwrap_or(0);
        println!("[one-shot] prompt sent; watching for completion");
        let _ = std::io::stdout().flush();
        let shim_path = state_dir.join("sessions/aviary.json");
        let mut idle_since = 0u64;
        loop {
            thread::sleep(Duration::from_secs(3));
            let parsed = fs::read_to_string(&shim_path)
                .ok()
                .and_then(|s| serde_json::from_str::<Value>(&s).ok());
            let Some(d) = parsed else {
                idle_since = 0;
                continue;
            };
            let st = d.get("status").and_then(Value::as_str).unwrap_or("");
            let bg = d.get("bgTasks").and_then(Value::as_u64).unwrap_or(0);
            let ts = d
                .get("statusUpdatedAt")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let now = now_secs();
            if st == "idle" && bg == 0 && ts > sent_ms {
                if idle_since == 0 {
                    idle_since = now;
                }
                if now.saturating_sub(idle_since) >= 60 {
                    let _ = fs::write(&marker, format!("done {now} idle=60s bg=0\n"));
                    let _ = fs::remove_file(&shim_path);
                    println!(
                        "[one-shot] done; waiting for Jarvis to archive + destroy this machine"
                    );
                    let _ = std::io::stdout().flush();
                    return;
                }
            } else {
                idle_since = 0;
            }
        }
    });
}

fn ensure_tmux(wd: &str, model: &str, a_dir: &Path) {
    let _ = Command::new("tmux")
        .args(["kill-session", "-t", TMUX_SESSION])
        .stderr(Stdio::null())
        .status();
    let short_model = model.strip_prefix("aviary/").unwrap_or(model);
    let gw_log = a_dir.join("gateway.out");
    let sup_log = a_dir.join("supervisor.out");
    let pane_cmd = format!(
        "echo 'Antigravity ({short_model}) under the aviary supervisor — https://chat.deyaochen.com'; tail -n 200 -F {} {}",
        gw_log.display(),
        sup_log.display()
    );
    let _ = Command::new("tmux")
        .args([
            "new-session",
            "-d",
            "-s",
            TMUX_SESSION,
            "-x",
            "120",
            "-y",
            "40",
            "-c",
            wd,
            &pane_cmd,
        ])
        .status();
}

pub fn run(args: &[String]) -> Result<ExitCode, String> {
    let wd = args
        .first()
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| format!("{HOME}/workspace"));
    // SAFETY: single-threaded before background threads spawn below.
    unsafe {
        std::env::set_var("HOME", HOME);
        std::env::set_var(
            "PATH",
            format!("{HOME}/.local/bin:/usr/local/bin:/usr/bin:/bin"),
        );
    }

    // Restore Antigravity OAuth token before sandbox boot (when present in this session's stores).
    if !env("ANTIGRAVITY_TOKEN").trim().is_empty() {
        crate::antigravity::restore_token();
    }

    fetch_sandbox_and_home();

    let state_dir = PathBuf::from(HOME).join(".claude");
    let _ = fs::create_dir_all(state_dir.join("sessions"));
    let a_dir = PathBuf::from(HOME).join(".aviary");
    let _ = fs::create_dir_all(&a_dir);
    let _ = fs::set_permissions(&a_dir, fs::Permissions::from_mode(0o700));
    let boot = a_dir.join("boot.env");
    let model = env_or("SESSION_MODEL", DEFAULT_MODEL);
    let label = env("SESSION_LABEL");
    let machine = {
        let s = env("SESSION_ID");
        if !s.is_empty() {
            s
        } else {
            let f = env("FLY_MACHINE_ID");
            if !f.is_empty() {
                f
            } else {
                fs::read_to_string("/etc/hostname")
                    .unwrap_or_else(|_| "aviary".into())
                    .trim()
                    .to_string()
            }
        }
    };
    let mirror = state_dir.join("projects/-home-claude-workspace");
    let _ = fs::create_dir_all(&mirror);
    let image = image_digest_from_ref(&env("FLY_IMAGE_REF"));

    say(&format!(
        "harness up in {wd} (model: {model}, name: {})",
        if label.is_empty() { "auto" } else { &label }
    ));

    spawn_gateway(
        a_dir.clone(),
        boot.clone(),
        machine.clone(),
        image,
        model.clone(),
    );
    spawn_tunnel(a_dir.clone(), machine.clone());
    spawn_supervisor(a_dir.clone(), state_dir.clone(), boot, wd.clone());
    ensure_tmux(&wd, &model, &a_dir);
    spawn_token_sync();
    spawn_first_prompt(a_dir.clone(), state_dir.clone(), machine.clone());
    spawn_inbox(a_dir.clone(), state_dir.clone());
    spawn_one_shot(state_dir.clone());
    spawn_shim(
        state_dir.clone(),
        mirror.clone(),
        machine,
        label,
        std::process::id(),
    );
    spawn_mirror(a_dir.clone(), mirror);

    let one_shot_done = state_dir.join(".one-shot-done");
    loop {
        let has_tmux = Command::new("tmux")
            .args(["has-session", "-t", TMUX_SESSION])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !has_tmux && !one_shot_done.exists() {
            ensure_tmux(&wd, &model, &a_dir);
        }
        thread::sleep(Duration::from_secs(5));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_digest_parses_fly_ref_or_zeros() {
        assert_eq!(
            image_digest_from_ref("ghcr.io/de0ch/jarvis4-session:sha-abc@sha256:deadbeef"),
            "sha256:deadbeef"
        );
        assert_eq!(
            image_digest_from_ref(""),
            format!("sha256:{}", "0".repeat(64))
        );
    }

    #[test]
    fn shim_entry_tracks_status_and_timestamps() {
        assert!(shim_entry(&json!({"ready": false}), &json!({}), "s1", "", 42, 1000).is_none());
        let e1 = shim_entry(
            &json!({"ready": true, "status": "busy", "conversationId": "c-1"}),
            &json!({}),
            "s1",
            "My Chat",
            42,
            1000,
        )
        .unwrap();
        assert_eq!(e1["status"], "busy");
        assert_eq!(e1["sessionId"], "c-1");
        assert_eq!(e1["name"], "My Chat");
        assert_eq!(e1["bridgeSessionId"], "aviary:s1");
        assert_eq!(e1["statusUpdatedAt"], 1000);
        assert_eq!(e1["lastActivityMs"], 1000);

        let e2 = shim_entry(
            &json!({"ready": true, "status": "idle", "conversationId": "c-1"}),
            &e1,
            "s1",
            "",
            42,
            2000,
        )
        .unwrap();
        assert_eq!(e2["status"], "idle");
        assert_eq!(e2["bgTasks"], 0);
        assert_eq!(e2["name"], "My Chat");
        assert_eq!(e2["statusUpdatedAt"], 2000);
        assert_eq!(e2["lastActivityMs"], 1000);
        assert_eq!(e2["startedAt"], 1000);

        let e3 = shim_entry(
            &json!({"ready": true, "status": "shell", "backgroundTasks": 3, "conversationId": "c-1"}),
            &e2,
            "s1",
            "",
            42,
            3000,
        )
        .unwrap();
        assert_eq!(e3["status"], "shell");
        assert_eq!(e3["bgTasks"], 3);

        let e4 = shim_entry(
            &json!({"ready": true, "status": "shell", "conversationId": "c-1"}),
            &e2,
            "s1",
            "",
            42,
            4000,
        )
        .unwrap();
        assert_eq!(e4["status"], "shell");
        assert_eq!(e4["bgTasks"], 1);
    }

    #[test]
    fn title_line_is_compact_ai_title() {
        assert!(title_line("   ", "c-1").is_none());
        let l = title_line(" Refactor ", "c-1").unwrap();
        assert!(l.contains("\"type\":\"ai-title\""));
        assert!(l.contains("\"aiTitle\":\"Refactor\""));
        assert!(l.ends_with('\n'));
    }
}
