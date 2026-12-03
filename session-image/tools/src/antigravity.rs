//! harness-antigravity: Gemini 4 Neon in Google's Antigravity CLI (`agy`), in this machine's tmux pane `claude`.
//!
//! What it does, in the order it happens (Deyao, 2026-11-29: "another harness option"):
//!   - fetches the pinned `agy` build on first use (the image has no room for 281 MB: Fly's 8 GiB unpack limit),
//!     checks its sha512, installs it as ~/.local/bin/agy;
//!   - restores the Google login from the `antigravity-auth` store's ANTIGRAVITY_TOKEN into
//!     ~/.gemini/antigravity-cli/antigravity-oauth-token (a fresh machine has no login of its own), and writes a
//!     refreshed token back to the store;
//!   - pre-accepts the CLI's onboarding and the workspace trust prompt (settings.json trustedWorkspaces,
//!     cache/onboarding.json, cache/nux_state.json), so a new machine boots straight into the chat;
//!   - turns the working dir's AGENTS.md / CLAUDE.md (its `@` includes expanded) into ~/.gemini/GEMINI.md when needed
//!     (single-repo AGENTS.md without `@` includes is loaded natively by the CLI), and links the workspace's skills
//!     under the CLI's global customization root;
//!   - runs `agy --remote-control` (the Antigravity Remote Control dashboard is the remote; its takeover URL is
//!     printed in the pane) and keeps it alive;
//!   - keeps everything Jarvis reads in the shape a Claude session has: the status shim
//!     (~/.claude/sessions/<pid>.json), Claude-shaped transcripts (~/.claude/projects/<slug>/<conversation>.jsonl),
//!     the tmux session `claude`, the first-prompt and one-shot markers, and the harness inbox
//!     (~/.claude/harness-inbox/*.txt, typed into the pane as Deyao's own prompt);
//!   - a login code Deyao sends as a message (`4/…`) goes into the CLI's sign-in prompt instead of the chat.

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

pub const TAG: &str = "[antigravity]";
const HOME: &str = "/home/claude";
const STATE: &str = "/home/claude/.claude";
const AGY_DATA: &str = "/home/claude/.gemini/antigravity-cli";
const AGY_BIN: &str = "/home/claude/.local/bin/agy";
const TMUX_SESSION: &str = "claude";
const TOKEN_STORE: &str = "antigravity-auth";
const TOKEN_KEY: &str = "ANTIGRAVITY_TOKEN";
const TOKEN_EXPLAIN: &str = "Antigravity CLI (agy) OAuth token of Deyao's Google AI Ultra account chendeyao000@gmail.com, for the aviary and antigravity harnesses (Gemini 4 Neon): restored into ~/.gemini/antigravity-cli/antigravity-oauth-token at session boot, and rewritten here when the CLI rotates it.";
const DEFAULT_MODEL: &str = "gemini-4-neon-high";
const DEFAULT_RULES_BUDGET: usize = 24_000;

/// the pinned release (session-image/antigravity.json): one build, its sha512, checked before it runs
#[derive(serde::Deserialize)]
struct Pin {
    version: String,
    url: String,
    sha512: String,
}

fn pin() -> Result<Pin, String> {
    serde_json::from_str(include_str!("../antigravity.json"))
        .map_err(|e| format!("antigravity.json: {e}"))
}

fn say(msg: &str) {
    println!("{TAG} {msg}");
    let _ = std::io::stdout().flush();
}

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_default()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ------------------------------------------------------------------ the binary -------------------------------

fn download_agy(p: &Pin) -> Result<(), String> {
    let dir = Path::new("/tmp/antigravity-download");
    let _ = fs::remove_dir_all(dir);
    fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    let tar = dir.join("cli.tar.gz");
    say(&format!(
        "fetching agy {} ({}), first use on this machine",
        p.version, p.url
    ));
    // curl, not the crate's http client: the tools' ureq has no TLS backend (it only talks to the machine's local
    // proxy over http), and this download is https
    let st = Command::new("curl")
        .args(["-fsSL", "--retry", "3", "--max-time", "600", "-o"])
        .arg(&tar)
        .arg(&p.url)
        .status()
        .map_err(|e| format!("curl: {e}"))?;
    if !st.success() {
        return Err(format!("curl {url} failed: {st}", url = p.url));
    }
    let got = Command::new("sha512sum")
        .arg(&tar)
        .output()
        .map_err(|e| format!("sha512sum: {e}"))?;
    let hex = String::from_utf8_lossy(&got.stdout)
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string();
    if hex != p.sha512 {
        return Err(format!(
            "agy {}: sha512 {hex} is not the pin {}",
            p.version, p.sha512
        ));
    }
    let ex = Command::new("tar")
        .args(["xzf"])
        .arg(&tar)
        .arg("-C")
        .arg(dir)
        .status()
        .map_err(|e| format!("tar: {e}"))?;
    if !ex.success() {
        return Err(format!("tar xzf {} failed: {ex}", tar.display()));
    }
    let bin = dir.join("antigravity");
    if !bin.exists() {
        return Err("the archive holds no `antigravity` binary".into());
    }
    let target = Path::new(AGY_BIN);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    // copy, not rename: /tmp and /home/claude can be different filesystems on a machine (rename would be EXDEV)
    fs::copy(&bin, target).map_err(|e| format!("install {}: {e}", target.display()))?;
    let _ = fs::set_permissions(target, fs::Permissions::from_mode(0o755));
    let _ = fs::remove_dir_all(dir);
    say(&format!("agy {} installed at {AGY_BIN}", p.version));
    Ok(())
}

/// the CLI's own `--version`, or "" when it cannot run
fn agy_version() -> String {
    Command::new(AGY_BIN)
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn ensure_agy() -> Result<(), String> {
    // a self-updated build is newer than the pin: never downgrade it
    if Path::new(AGY_BIN).exists() && !agy_version().is_empty() {
        return Ok(());
    }
    download_agy(&pin()?)
}

// ------------------------------------------------------------------ state ------------------------------------

fn write_mode(path: &Path, text: &str, mode: u32) -> Result<(), String> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).map_err(|e| format!("mkdir {}: {e}", p.display()))?;
    }
    fs::write(path, text).map_err(|e| format!("write {}: {e}", path.display()))?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    Ok(())
}

fn read_json(path: &Path) -> Value {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}))
}

/// Pushes the Antigravity OAuth token to the router (`POST $JARVIS_URL/api/gemini/login` via the machine's local
/// signed proxy) so Jarvis 4 Settings can display Gemini quota usage. Best-effort and deduplicated per token value.
fn push_token_to_router(tok: &str) {
    let trimmed = tok.trim();
    if trimmed.is_empty() {
        return;
    }
    let base = env("JARVIS_URL");
    let base = base.trim_end_matches('/');
    if base.is_empty() {
        return;
    }
    let stamp = Path::new(AGY_DATA).join(".token-router-pushed");
    let client_id = env("GEMINI_OAUTH_CLIENT_ID");
    let client_secret = env("GEMINI_OAUTH_CLIENT_SECRET");
    let mark_src = format!("{trimmed}|{client_id}|{client_secret}");
    let mark = format!(
        "{}:{}",
        mark_src.len(),
        mark_src.bytes().fold(0u64, |acc, b| acc
            .wrapping_mul(131)
            .wrapping_add(u64::from(b)))
    );
    if fs::read_to_string(&stamp).ok().as_deref() == Some(mark.as_str()) {
        return;
    }
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(5))
        .try_proxy_from_env(false)
        .build();
    let mut payload = json!({ "token": trimmed });
    if !client_id.is_empty() {
        payload["clientId"] = json!(client_id);
    }
    if !client_secret.is_empty() {
        payload["clientSecret"] = json!(client_secret);
    }
    let body = payload.to_string();
    match agent
        .post(&format!("{base}/api/gemini/login"))
        .set("Content-Type", "application/json")
        .send_string(&body)
    {
        Ok(r) if r.status() < 300 => {
            let _ = write_mode(&stamp, &mark, 0o600);
            say("synced Gemini login to router for usage tracking");
        }
        Ok(r) => say(&format!(
            "WARN router /api/gemini/login answered HTTP {}",
            r.status()
        )),
        Err(e) => say(&format!("WARN router /api/gemini/login: {e}")),
    }
}

/// the store's token into the CLI's file when the file is missing (or empty): a fresh machine has no login
pub(crate) fn restore_token() {
    let path = Path::new(AGY_DATA).join("antigravity-oauth-token");
    if fs::metadata(&path).map(|m| m.len() > 0).unwrap_or(false) {
        if let Ok(existing) = fs::read_to_string(&path) {
            push_token_to_router(&existing);
        }
        return;
    }
    let tok = env(TOKEN_KEY);
    if tok.trim().is_empty() {
        say(
            "no ANTIGRAVITY_TOKEN in this session's stores and no login on disk: sign in from the Terminal panel",
        );
        return;
    }
    match write_mode(&path, &tok, 0o600) {
        Ok(()) => {
            say("login restored from the antigravity-auth store");
            push_token_to_router(&tok);
        }
        Err(e) => say(&format!("WARN the store token could not be written: {e}")),
    }
}

/// a token the CLI refreshed (it rewrites the file) goes back to the store, so the next machine starts signed in
pub(crate) fn sync_token() {
    let path = Path::new(AGY_DATA).join("antigravity-oauth-token");
    let Ok(tok) = fs::read_to_string(&path) else {
        return;
    };
    if tok.trim().is_empty() {
        return;
    }
    push_token_to_router(&tok);
    if tok == env(TOKEN_KEY) {
        return;
    }
    let stamp = Path::new(AGY_DATA).join(".token-synced");
    let mark = format!("{}|{}", tok.len(), now_ms() / 60_000);
    if fs::read_to_string(&stamp).ok().as_deref() == Some(mark.as_str()) {
        return;
    }
    let mut child = match Command::new("jarvis")
        .args([
            "put-key",
            TOKEN_STORE,
            TOKEN_KEY,
            "--explain",
            TOKEN_EXPLAIN,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            say(&format!("WARN jarvis put-key did not start: {e}"));
            return;
        }
    };
    if let Some(mut si) = child.stdin.take() {
        let _ = si.write_all(tok.as_bytes());
    }
    match child.wait_with_output() {
        Ok(o) if o.status.success() => {
            let _ = write_mode(&stamp, &mark, 0o600);
            say("the CLI's token was written back to the antigravity-auth store");
        }
        Ok(o) => say(&format!(
            "WARN jarvis put-key failed ({}): {}",
            o.status,
            String::from_utf8_lossy(&o.stderr).trim()
        )),
        Err(e) => say(&format!("WARN jarvis put-key: {e}")),
    }
}

/// Antigravity's first-run wizard and its trust prompt, pre-accepted (the CLI's own state files)
fn prepare_cli_state(wd: &Path) {
    let d = Path::new(AGY_DATA);
    let _ = write_mode(
        &d.join("cache/onboarding.json"),
        r#"{"consumerOnboardingComplete":true,"enterpriseOnboardingComplete":false,"onboardingComplete":true}"#,
        0o600,
    );
    let _ = write_mode(
        &d.join("cache/nux_state.json"),
        r#"{"dismissed":[77]}"#,
        0o600,
    );
    let mut trusted = read_json(&d.join("settings.json"));
    if !trusted.is_object() {
        trusted = json!({});
    }
    let mut list: Vec<String> = trusted
        .get("trustedWorkspaces")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    for p in [wd.to_path_buf(), Path::new(HOME).join("workspace")] {
        let s = p.display().to_string();
        if !list.contains(&s) {
            list.push(s);
        }
    }
    trusted["trustedWorkspaces"] = json!(list);
    let _ = write_mode(
        &d.join("settings.json"),
        &serde_json::to_string_pretty(&trusted).unwrap_or_default(),
        0o600,
    );
    // the name a remote-control DAEMON would use (the interactive instance names itself "<hex>-<words>" in the
    // dashboard; this key is not read by the TUI, so the label is only a convenience for the daemon path)
    let label: String = env("SESSION_LABEL")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .chars()
        .take(48)
        .collect();
    if !label.is_empty() {
        let path = Path::new(HOME).join(".gemini/config/config.json");
        let mut cfg = read_json(&path);
        if !cfg.is_object() {
            cfg = json!({});
        }
        if !cfg.get("userSettings").is_some_and(Value::is_object) {
            cfg["userSettings"] = json!({});
        }
        cfg["userSettings"]["cliRemoteControlHostname"] = json!(label);
        let _ = write_mode(
            &path,
            &serde_json::to_string_pretty(&cfg).unwrap_or_default(),
            0o600,
        );
    }
}

// ------------------------------------------------------------------ rules -------------------------------------

/// Claude's `@path` includes, expanded (Antigravity reads GEMINI.md/AGENTS.md and has no bare `@path` include syntax).
/// Returns whether any `@path` include was expanded.
fn expand_imports(path: &Path, depth: usize, seen: &mut Vec<PathBuf>, out: &mut String) -> bool {
    if depth > 4 || out.len() >= DEFAULT_RULES_BUDGET {
        return false;
    }
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    let abs = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if seen.contains(&abs) {
        return false;
    }
    seen.push(abs);
    let dir = path.parent().unwrap_or(Path::new("."));
    let mut expanded = false;
    for line in text.lines() {
        if out.len() >= DEFAULT_RULES_BUDGET {
            break;
        }
        let t = line.trim();
        if let Some(rest) = t.strip_prefix('@')
            && !rest.is_empty()
            && !rest.contains(' ')
        {
            let p = if Path::new(rest).is_absolute() {
                PathBuf::from(rest)
            } else {
                dir.join(rest)
            };
            if p.exists() {
                expanded = true;
                out.push_str(&format!("\n<!-- {rest} -->\n"));
                expand_imports(&p, depth + 1, seen, out);
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    expanded
}

fn truncate_utf8(s: &mut String, max_bytes: usize) {
    if s.len() <= max_bytes {
        return;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
}

/// the rulebook Antigravity reads everywhere: the working dir's AGENTS.md / CLAUDE.md (or the workspace's), flattened.
/// When `wd/AGENTS.md` exists and expanded no `@` imports (e.g. a single-repo session), Antigravity loads it natively
/// so we don't duplicate it into ~/.gemini/GEMINI.md.
fn write_rules(wd: &Path) {
    let gemini_md = Path::new(HOME).join(".gemini/GEMINI.md");
    let wd_agents = wd.join("AGENTS.md");
    let candidates = [
        wd_agents.clone(),
        wd.join("CLAUDE.md"),
        Path::new(HOME).join("workspace/AGENTS.md"),
        Path::new(HOME).join("workspace/CLAUDE.md"),
    ];
    let Some(src) = candidates.iter().find(|p| p.exists()) else {
        return;
    };
    let mut out = String::from("# Jarvis session rules\n");
    let mut seen = Vec::new();
    let expanded = expand_imports(src, 0, &mut seen, &mut out);
    if *src == wd_agents && !expanded {
        let _ = fs::remove_file(&gemini_md);
        say(&format!(
            "rules: {} (loaded natively by CLI)",
            src.display()
        ));
        return;
    }
    truncate_utf8(&mut out, DEFAULT_RULES_BUDGET);
    let _ = write_mode(&gemini_md, &out, 0o600);
    say(&format!("rules: {} ({} bytes)", src.display(), out.len()));
}

/// the workspace's Claude skills, discovered from the CLI's global customization root
fn link_skills(wd: &Path) {
    let skills = wd.join(".claude/skills");
    if !skills.is_dir() {
        return;
    }
    let link = Path::new(HOME).join(".gemini/config/.agents/skills");
    if let Some(p) = link.parent() {
        let _ = fs::create_dir_all(p);
    }
    let _ = fs::remove_file(&link);
    match std::os::unix::fs::symlink(&skills, &link) {
        Ok(()) => say(&format!("skills: {} linked for the CLI", skills.display())),
        Err(e) => say(&format!("WARN skills link: {e}")),
    }
}

// ------------------------------------------------------------------ tmux --------------------------------------

fn tmux(args: &[&str]) -> Option<String> {
    Command::new("tmux")
        .args(args)
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
}

fn pane() -> String {
    tmux(&["capture-pane", "-p", "-t", TMUX_SESSION]).unwrap_or_default()
}

fn send_literal(text: &str) {
    let _ = Command::new("tmux")
        .args(["send-keys", "-t", TMUX_SESSION, "-l", "--", text])
        .status();
}

fn send_key(key: &str) {
    let _ = Command::new("tmux")
        .args(["send-keys", "-t", TMUX_SESSION, key])
        .status();
}

/// type a whole prompt: lines joined with Ctrl+J (a newline in the box; Enter submits)
fn type_text(text: &str) {
    for (i, line) in text.lines().enumerate() {
        if i > 0 {
            send_key("C-j");
        }
        if !line.is_empty() {
            send_literal(&line.replace('\t', "  "));
        }
    }
}

/// Parse `(state, ppid)` from a Linux `/proc/<pid>/stat` line (`<pid> (<comm>) <state> <ppid> ...`).
fn proc_stat_state_ppid(stat: &str) -> Option<(char, u32)> {
    let after = stat.rsplit_once(')')?.1.trim_start();
    let mut parts = after.split_whitespace();
    let state = parts.next()?.chars().next()?;
    let ppid = parts.next()?.parse::<u32>().ok()?;
    Some((state, ppid))
}

fn agy_pid() -> u32 {
    fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()))
        .find(|pid| {
            let is_agy = fs::read(format!("/proc/{pid}/comm"))
                .map(|b| String::from_utf8_lossy(&b).trim() == "agy")
                .unwrap_or(false);
            if !is_agy {
                return false;
            }
            // Skip defunct/zombie `agy` processes so we never report a dead PID or miss a crash.
            fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|s| proc_stat_state_ppid(&s))
                .is_some_and(|(state, _)| state != 'Z' && state != 'X')
        })
        .unwrap_or(0)
}

fn live_children(parent: u32) -> usize {
    if parent == 0 {
        return 0;
    }
    fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()))
        .filter(|pid| {
            fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|s| proc_stat_state_ppid(&s))
                .is_some_and(|(state, ppid)| ppid == parent && state != 'Z' && state != 'X')
        })
        .count()
}

fn model_name() -> String {
    let m = env("SESSION_MODEL");
    let m = m.strip_prefix("antigravity/").unwrap_or(&m).trim();
    if m.is_empty() {
        DEFAULT_MODEL.to_string()
    } else {
        m.to_string()
    }
}

fn perm_mode() -> String {
    fs::read_to_string(Path::new(STATE).join(".permission-mode"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let m = env("SESSION_PERMISSION_MODE");
            if m.is_empty() { "auto".into() } else { m }
        })
}

fn conversation_exists() -> bool {
    fs::read_dir(Path::new(AGY_DATA).join("brain"))
        .map(|d| d.flatten().next().is_some())
        .unwrap_or(false)
}

fn start_host(wd: &Path) {
    let _ = Command::new("tmux")
        .args(["kill-session", "-t", TMUX_SESSION])
        .output();
    let mode = perm_mode();
    let mut args: Vec<String> = vec![
        "new-session".into(),
        "-d".into(),
        "-s".into(),
        TMUX_SESSION.into(),
        "-x".into(),
        "120".into(),
        "-y".into(),
        "40".into(),
        "-c".into(),
        wd.display().to_string(),
    ];
    args.push("env".into());
    args.push(format!("HOME={HOME}"));
    args.push(format!(
        "PATH={HOME}/.local/bin:/usr/local/bin:/usr/bin:/bin"
    ));
    args.push(AGY_BIN.into());
    args.push("--remote-control".into());
    if mode == "bypass" {
        args.push("--dangerously-skip-permissions".into());
    } else {
        args.push("--mode".into());
        args.push("auto".into());
    }
    args.push("--model".into());
    args.push(model_name());
    if conversation_exists() {
        args.push("--continue".into());
    }
    match Command::new("tmux").args(&args).status() {
        Ok(st) if st.success() => say(&format!(
            "started agy ({}, perm {mode}) in {}",
            model_name(),
            wd.display()
        )),
        Ok(st) => say(&format!("WARN tmux new-session failed: {st}")),
        Err(e) => say(&format!("WARN tmux did not run: {e}")),
    }
}

/// the pane's input box is ready (the CLI's prompt), not a dialog or a notice
fn at_input() -> bool {
    let p = pane();
    if p.trim().is_empty() {
        return false;
    }
    if p.contains("esc to dismiss") {
        return false;
    }
    if p.contains("Select login method") || p.contains("authorization code") {
        return false;
    }
    // a menu's options are "> 1. …": that is a dialog, never the input box
    if p.lines().any(|l| {
        l.trim_start().starts_with("> ") && l.trim_start()[2..].starts_with(char::is_numeric)
    }) {
        return false;
    }
    p.lines().any(|l| l.trim_start().starts_with('>'))
}

/// Antigravity asks for a tool permission with a menu (auto mode only; bypass skips it)
fn waiting_for_approval() -> bool {
    let p = pane();
    (p.contains("Allow") || p.contains("Deny") || p.contains("Do you want"))
        && (p.contains("↑/↓") || p.contains("Yes") || p.contains("No"))
}

/// A startup notice ("Auto is now the default agent mode", a new model) sits over the input box until Escape. Escape
/// also interrupts a running turn, so it is sent only while the shim says the CLI is not busy.
fn dismiss_notice() {
    let p = pane();
    if !p.contains("esc to dismiss") {
        return;
    }
    let shim = read_json(&Path::new(STATE).join("sessions/antigravity.json"));
    if shim.get("status").and_then(|s| s.as_str()) == Some("busy") {
        return;
    }
    send_key("Escape");
    thread::sleep(Duration::from_millis(400));
}

fn login_menu_showing() -> bool {
    pane().contains("Select login method")
}

/// the OAuth URL the CLI prints, unwrapped from the pane (it wraps at the terminal's width), so Deyao can open it
/// without copying forty lines by hand; also written to ~/artifacts/antigravity-login-url.txt
fn login_url() -> Option<String> {
    let p = pane();
    let at = p.find("https://accounts.google.com")?;
    let mut out = String::new();
    for (i, line) in p[at..].lines().enumerate() {
        let t = line.trim();
        if i > 0 && !t.starts_with(|c: char| c.is_ascii_alphanumeric() || "-_%&=?/.+:".contains(c))
        {
            break;
        }
        out.push_str(t);
        if t.contains("state=") {
            break;
        }
    }
    // a partial URL is useless: the pager may cut it below the fold, and then the Terminal panel is the place to read it
    (out.contains("state=") && out.len() > 30).then_some(out)
}

/// one typist at a time: the first prompt and the inbox loop both type into the same input box
static TYPE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn type_prompt(text: &str) -> bool {
    let _g = TYPE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    dismiss_notice();
    if !at_input() {
        return false;
    }
    type_text(text);
    thread::sleep(Duration::from_millis(600));
    send_key("Enter");
    true
}

// ------------------------------------------------------------------ status ------------------------------------

fn newest_conversation() -> Option<(String, PathBuf)> {
    let mut best: Option<(SystemTime, String, PathBuf)> = None;
    let dir = Path::new(AGY_DATA).join("brain");
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        let id = e.file_name().to_string_lossy().to_string();
        let full = e
            .path()
            .join(".system_generated/logs/transcript_full.jsonl");
        let p = if full.exists() {
            full
        } else {
            e.path().join(".system_generated/logs/transcript.jsonl")
        };
        let Ok(m) = fs::metadata(&p).and_then(|m| m.modified()) else {
            continue;
        };
        if best.as_ref().map(|(t, _, _)| m > *t).unwrap_or(true) {
            best = Some((m, id, p));
        }
    }
    best.map(|(_, id, p)| (id, p))
}

fn records(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .map(|s| {
            s.lines()
                .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                .collect()
        })
        .unwrap_or_default()
}

/// busy while the last record is a tool still running, or the user's turn has no answer yet
fn status_of(rs: &[Value]) -> &'static str {
    let Some(last) = rs.last() else {
        return "idle";
    };
    if last.get("status").and_then(|s| s.as_str()) == Some("RUNNING") {
        return "busy";
    }
    if last.get("type").and_then(|s| s.as_str()) == Some("USER_INPUT") {
        return "busy";
    }
    // a tool record whose step sits after the last model text: still working
    let last_user = rs
        .iter()
        .rposition(|r| r.get("type").and_then(|s| s.as_str()) == Some("USER_INPUT"));
    let last_model = rs.iter().rposition(|r| {
        r.get("type").and_then(|s| s.as_str()) == Some("PLANNER_RESPONSE")
            && r.get("content")
                .and_then(|c| c.as_str())
                .is_some_and(|c| !c.trim().is_empty() && c.trim() != "None")
    });
    match (last_user, last_model) {
        (Some(u), Some(m)) if u > m => "busy",
        (Some(_), None) => "busy",
        _ => "idle",
    }
}

fn last_user_ms(rs: &[Value]) -> u64 {
    rs.iter()
        .rfind(|r| r.get("type").and_then(|s| s.as_str()) == Some("USER_INPUT"))
        .and_then(|r| r.get("created_at").and_then(|c| c.as_str()))
        .and_then(iso_ms)
        .unwrap_or(0)
}

fn iso_ms(s: &str) -> Option<u64> {
    // "2026-11-29T15:08:44Z": days since the epoch need a real date parser; the shim only needs an ordering, so a
    // hash of the second-resolution timestamp string is not enough — parse it as a UTC epoch with days_from_civil
    let s = s.trim().trim_end_matches('Z');
    let (date, time) = s.split_once('T')?;
    let mut d = date.split('-');
    let (y, m, d) = (
        d.next()?.parse::<i64>().ok()?,
        d.next()?.parse::<u32>().ok()?,
        d.next()?.parse::<u32>().ok()?,
    );
    let mut t = time.split(':');
    let (hh, mm, ss) = (
        t.next()?.parse::<i64>().ok()?,
        t.next()?.parse::<i64>().ok()?,
        t.next()?.split('.').next()?.parse::<i64>().ok()?,
    );
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = if y2 >= 0 { y2 } else { y2 - 399 } / 400;
    let yoe = y2 - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + hh * 3600 + mm * 60 + ss;
    u64::try_from(secs * 1000).ok()
}

fn write_shim(prev: &mut Value) {
    let (conv, path) = match newest_conversation() {
        Some(c) => c,
        None => (String::new(), PathBuf::new()),
    };
    let rs = if path.as_os_str().is_empty() {
        Vec::new()
    } else {
        records(&path)
    };
    let mut status = status_of(&rs);
    if status == "busy" && waiting_for_approval() {
        status = "waiting";
    }
    // a sign-in that needs Deyao is attention, not idleness: the session must not auto-pause while the menu waits
    if status == "idle" && (login_menu_showing() || pane().contains("authorization code")) {
        status = "waiting";
    }
    let pid = agy_pid();
    let label = env("SESSION_LABEL");
    let name = if label.is_empty() {
        first_user_text(&rs)
            .map(|t| t.lines().next().unwrap_or("").chars().take(60).collect())
            .filter(|s: &String| !s.trim().is_empty())
            .unwrap_or_else(|| "Antigravity".into())
    } else {
        label
    };
    let last_user = last_user_ms(&rs);
    let now = now_ms();
    let same = prev.get("pid").and_then(|v| v.as_u64()) == Some(pid as u64);
    let changed = prev.get("status").and_then(|v| v.as_str()) != Some(status)
        || prev.get("sessionId").and_then(|v| v.as_str()) != Some(conv.as_str())
        || last_user
            > prev
                .get("lastActivityMs")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
    let entry = json!({
        "pid": pid,
        "sessionId": if conv.is_empty() { "antigravity" } else { conv.as_str() },
        "name": name,
        "nameSource": "harness",
        "harness": "antigravity",
        "status": status,
        "statusUpdatedAt": if changed { now } else { prev.get("statusUpdatedAt").and_then(|v| v.as_u64()).unwrap_or(now) },
        "lastActivityMs": last_user.max(prev.get("lastActivityMs").and_then(|v| v.as_u64()).unwrap_or(0)),
        "startedAt": if same { prev.get("startedAt").and_then(|v| v.as_u64()).unwrap_or(now) } else { now },
        "bridgeSessionId": format!("antigravity:{}", env("SESSION_ID")),
        "agents": 0
    });
    if &entry != prev {
        let path = Path::new(STATE).join("sessions/antigravity.json");
        if let Some(p) = path.parent() {
            let _ = fs::create_dir_all(p);
        }
        let tmp = path.with_extension("json.tmp");
        if write_mode(&tmp, &entry.to_string(), 0o644).is_ok() {
            let _ = fs::rename(&tmp, &path);
        }
        *prev = entry;
    }
}

// ------------------------------------------------------------------ transcripts -------------------------------

/// a stable 128-bit id from a string (FNV-1a twice, different offsets): entry uuids dedupe across re-exports
fn hash_id(seed: &str) -> String {
    let fnv = |offset: u64, bytes: &[u8]| {
        let mut h = offset;
        for b in bytes {
            h ^= *b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        h
    };
    let a = fnv(0xcbf29ce484222325, seed.as_bytes());
    let b = fnv(0x84222325cbf29ce4, seed.as_bytes());
    format!("{a:016x}{b:016x}")
}

fn extract_user_request(content: &str) -> String {
    if let Some(i) = content.find("<USER_REQUEST>") {
        let rest = &content[i + "<USER_REQUEST>".len()..];
        let end = rest.find("</USER_REQUEST>").unwrap_or(rest.len());
        return rest[..end].trim().to_string();
    }
    content.trim().to_string()
}

fn first_user_text(rs: &[Value]) -> Option<String> {
    rs.iter()
        .find(|r| r.get("type").and_then(|s| s.as_str()) == Some("USER_INPUT"))
        .and_then(|r| r.get("content").and_then(|c| c.as_str()))
        .map(extract_user_request)
        .filter(|s| !s.is_empty())
}

fn slug(wd: &Path) -> String {
    wd.display()
        .to_string()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect()
}

/// the brain transcript as Claude Code's JSONL (what the dashboard, title, archive and search read)
fn convert(id: &str, wd: &Path, rs: &[Value], model: &str) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    let mut parent: Option<String> = None;
    let push = |out: &mut Vec<Value>,
                parent: &mut Option<String>,
                key: &str,
                ts: &str,
                kind: &str,
                message: Value| {
        let uuid = hash_id(&format!("{id}:{key}"));
        let mut e = json!({
            "type": kind,
            "uuid": uuid,
            "parentUuid": parent.clone(),
            "sessionId": id,
            "timestamp": ts,
            "cwd": wd.display().to_string(),
            "harness": "antigravity",
            "message": message,
        });
        if kind == "assistant" {
            e["message"]["model"] = json!(model);
        }
        *parent = Some(uuid);
        out.push(e);
    };
    for (i, r) in rs.iter().enumerate() {
        let ty = r.get("type").and_then(|s| s.as_str()).unwrap_or("");
        let ts = r.get("created_at").and_then(|s| s.as_str()).unwrap_or("");
        match ty {
            "USER_INPUT" => {
                let text = r
                    .get("content")
                    .and_then(|s| s.as_str())
                    .map(extract_user_request)
                    .unwrap_or_default();
                if !text.is_empty() {
                    push(
                        &mut out,
                        &mut parent,
                        &format!("u{i}"),
                        ts,
                        "user",
                        json!({"role": "user", "content": [{"type": "text", "text": text}]}),
                    );
                }
            }
            "PLANNER_RESPONSE" => {
                let mut content: Vec<Value> = Vec::new();
                if let Some(t) = r
                    .get("thinking")
                    .and_then(|s| s.as_str())
                    .filter(|s| !s.trim().is_empty())
                {
                    content.push(json!({"type": "thinking", "thinking": t}));
                }
                if let Some(t) = r
                    .get("content")
                    .and_then(|s| s.as_str())
                    .filter(|s| !s.trim().is_empty() && s.trim() != "None")
                {
                    content.push(json!({"type": "text", "text": t}));
                }
                if let Some(calls) = r.get("tool_calls").and_then(|c| c.as_array()) {
                    for (j, c) in calls.iter().enumerate() {
                        content.push(json!({
                            "type": "tool_use",
                            "id": format!("toolu_{}", hash_id(&format!("{id}:{i}:{j}"))),
                            "name": c.get("name").and_then(|n| n.as_str()).unwrap_or("tool"),
                            "input": c.get("args").cloned().unwrap_or_else(|| json!({})),
                        }));
                    }
                }
                if !content.is_empty() {
                    push(
                        &mut out,
                        &mut parent,
                        &format!("a{i}"),
                        ts,
                        "assistant",
                        json!({"role": "assistant", "content": content}),
                    );
                }
            }
            _ => {}
        }
    }
    if let Some(first) = first_user_text(rs) {
        let title: String = first
            .lines()
            .next()
            .unwrap_or("")
            .chars()
            .take(80)
            .collect();
        out.push(json!({"type": "ai-title", "aiTitle": title, "sessionId": id}));
    }
    out
}

fn export_transcripts(wd: &Path) {
    let outdir = Path::new(STATE).join("projects").join(slug(wd));
    let _ = fs::create_dir_all(&outdir);
    for e in fs::read_dir(Path::new(AGY_DATA).join("brain"))
        .into_iter()
        .flatten()
        .flatten()
    {
        let id = e.file_name().to_string_lossy().to_string();
        let full = e
            .path()
            .join(".system_generated/logs/transcript_full.jsonl");
        let src = if full.exists() {
            full
        } else {
            e.path().join(".system_generated/logs/transcript.jsonl")
        };
        let Ok(m) = fs::metadata(&src) else {
            continue;
        };
        let stamp = format!(
            "{}|{}",
            m.len(),
            m.modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0)
        );
        let stamp_path = outdir.join(format!(".{id}.stamp"));
        let dst = outdir.join(format!("{id}.jsonl"));
        if dst.exists() && fs::read_to_string(&stamp_path).ok().as_deref() == Some(stamp.as_str()) {
            continue;
        }
        let rs = records(&src);
        if rs.is_empty() {
            continue;
        }
        let lines = convert(&id, wd, &rs, &model_name());
        let body: String = lines.iter().map(|l| format!("{l}\n")).collect();
        let tmp = outdir.join(format!(".{id}.jsonl.tmp"));
        if write_mode(&tmp, &body, 0o644).is_ok() && fs::rename(&tmp, &dst).is_ok() {
            let _ = write_mode(&stamp_path, &stamp, 0o600);
        }
    }
}

// ------------------------------------------------------------------ loops -------------------------------------

fn shim_loop(wd: PathBuf) {
    let mut prev = json!({});
    loop {
        write_shim(&mut prev);
        export_transcripts(&wd);
        thread::sleep(Duration::from_secs(3));
    }
}

fn first_prompt_loop(wd: PathBuf) {
    let marker = Path::new(STATE).join(".first-prompt-sent");
    let prompt = env("SESSION_PROMPT");
    let attachments = env("SESSION_ATTACHMENTS_JSON");
    if (prompt.is_empty() && attachments.is_empty()) || marker.exists() {
        return;
    }
    for _ in 0..1800 {
        if login_menu_showing() {
            thread::sleep(Duration::from_secs(2));
            continue;
        }
        dismiss_notice();
        if at_input() {
            break;
        }
        thread::sleep(Duration::from_secs(2));
    }
    if !at_input() {
        say("first prompt NOT sent: the CLI never reached its input box");
        return;
    }
    let f = Path::new(STATE).join("first-prompt.txt");
    let imgf = Path::new(STATE).join("first-prompt-images.txt");
    if attachments.is_empty() {
        let _ = write_mode(&f, &prompt, 0o600);
    } else {
        let _ = Command::new("/usr/local/bin/session-attachments")
            .arg(&f)
            .arg(&imgf)
            .status();
    }
    let text = fs::read_to_string(&f).unwrap_or_default();
    let images = fs::read_to_string(&imgf).unwrap_or_default();
    thread::sleep(Duration::from_secs(2));
    let _g = TYPE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    dismiss_notice();
    if !at_input() {
        say("first prompt NOT sent (the input box was not ready)");
        return;
    }
    type_text(&text);
    // images: a tmux paste of the paths attaches them (as in the Claude harness), then ONE Enter submits both
    if !images.trim().is_empty() {
        let _ = Command::new("tmux")
            .args([
                "load-buffer",
                "-b",
                "agyprompt",
                imgf.to_str().unwrap_or("/dev/null"),
            ])
            .status();
        let _ = Command::new("tmux")
            .args([
                "paste-buffer",
                "-p",
                "-d",
                "-b",
                "agyprompt",
                "-t",
                TMUX_SESSION,
            ])
            .status();
    }
    thread::sleep(Duration::from_millis(600));
    send_key("Enter");
    let _ = write_mode(&marker, "", 0o600);
    say(&format!(
        "first prompt sent ({} bytes{}, working dir {})",
        text.len(),
        if images.trim().is_empty() {
            ""
        } else {
            " + images"
        },
        wd.display()
    ));
}

fn inbox_loop() {
    let inbox = Path::new(STATE).join("harness-inbox");
    let _ = fs::create_dir_all(inbox.join("failed"));
    loop {
        let Ok(rd) = fs::read_dir(&inbox) else {
            thread::sleep(Duration::from_secs(2));
            continue;
        };
        let mut files: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("txt"))
            .collect();
        files.sort();
        for f in files {
            if Path::new(STATE).join(".one-shot-done").exists() {
                break;
            }
            let Ok(text) = fs::read_to_string(&f) else {
                continue;
            };
            let tok = text.trim();
            // a login code Deyao sends as a message goes into the CLI's sign-in prompt, not the chat
            if tok.starts_with("4/")
                && !tok.contains(char::is_whitespace)
                && tok.len() > 20
                && !at_input()
            {
                let _g = TYPE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                send_literal(tok);
                thread::sleep(Duration::from_millis(400));
                send_key("Enter");
                say("the sign-in code was typed into the CLI");
                let _ = fs::remove_file(&f);
                continue;
            }
            dismiss_notice();
            if !at_input() || waiting_for_approval() {
                continue;
            }
            if type_prompt(&text) {
                let _ = fs::remove_file(&f);
                say("typed a queued prompt");
            }
        }
        thread::sleep(Duration::from_secs(2));
    }
}

fn one_shot_loop(wd: PathBuf) {
    if env("SESSION_ONE_SHOT") != "1" {
        return;
    }
    let done = Path::new(STATE).join(".one-shot-done");
    let sent = Path::new(STATE).join(".first-prompt-sent");
    if done.exists() {
        return;
    }
    while !sent.exists() {
        thread::sleep(Duration::from_secs(5));
    }
    let sent_ms = fs::metadata(&sent)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    say("one-shot: prompt sent; watching for completion");
    let mut idle_since = 0u64;
    loop {
        thread::sleep(Duration::from_secs(3));
        let shim = read_json(&Path::new(STATE).join("sessions/antigravity.json"));
        let status = shim.get("status").and_then(|s| s.as_str()).unwrap_or("");
        let ts = shim
            .get("statusUpdatedAt")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let now = now_ms() / 1000;
        let bg = live_children(agy_pid());
        if status == "idle" && bg == 0 && ts > sent_ms {
            if idle_since == 0 {
                idle_since = now;
            }
            if now - idle_since >= 60 {
                export_transcripts(&wd);
                let _ = write_mode(&done, "done idle=60s\n", 0o600);
                say("one-shot done; exiting agy");
                send_key("Escape");
                thread::sleep(Duration::from_millis(600));
                send_literal("/exit");
                thread::sleep(Duration::from_millis(400));
                send_key("Enter");
                thread::sleep(Duration::from_secs(3));
                let _ = Command::new("tmux")
                    .args(["kill-session", "-t", TMUX_SESSION])
                    .status();
                say("agy exited; waiting for Jarvis to archive + destroy this machine");
                return;
            }
        } else {
            idle_since = 0;
        }
    }
}

// ------------------------------------------------------------------ run ---------------------------------------

pub fn run(args: &[String]) -> Result<ExitCode, String> {
    let wd = args
        .first()
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(HOME).join("workspace"));
    let _ = fs::create_dir_all(&wd);
    say(&format!(
        "harness up in {} (model {}, perm {})",
        wd.display(),
        model_name(),
        perm_mode()
    ));
    prepare_cli_state(&wd);
    restore_token();
    write_rules(&wd);
    link_skills(&wd);
    if let Err(e) = ensure_agy() {
        say(&format!(
            "WARN agy is not installed: {e} (retrying every 30 s)"
        ));
    }
    // a restart with the CLI still up is left alone; anything else launches it (resuming the newest conversation)
    let restart = env("JARVIS_HARNESS_START").parse::<u32>().unwrap_or(1);
    if !(restart > 1 && agy_pid() != 0) {
        if agy_pid() == 0 {
            start_host(&wd);
        }
    } else {
        say("restart: the CLI is still running; keeping it");
    }
    let shim_wd = wd.clone();
    thread::spawn(move || shim_loop(shim_wd));
    let first_wd = wd.clone();
    thread::spawn(move || first_prompt_loop(first_wd));
    thread::spawn(inbox_loop);
    let one_wd = wd.clone();
    thread::spawn(move || one_shot_loop(one_wd));
    // the sign-in menu: pick Google OAuth once so the URL is on screen for Deyao, and keep the CLI alive
    let mut oauth_chosen = false;
    loop {
        if Path::new(STATE).join(".one-shot-done").exists() {
            thread::sleep(Duration::from_secs(30));
            continue;
        }
        if login_menu_showing() && !oauth_chosen {
            send_key("1");
            thread::sleep(Duration::from_millis(300));
            send_key("Enter");
            oauth_chosen = true;
            thread::sleep(Duration::from_secs(4));
            if let Some(url) = login_url() {
                let f = Path::new(HOME).join("artifacts/antigravity-login-url.txt");
                let _ = write_mode(&f, &url, 0o600);
                say(&format!("SIGN-IN URL: {url}"));
                say("open it, then send the code the page gives as a message here");
            } else {
                say(
                    "sign-in needed: the URL is in the Terminal panel; send the code it gives as a message here",
                );
            }
        }
        if agy_pid() == 0 {
            if let Err(e) = ensure_agy() {
                say(&format!("agy missing: {e}; retrying in 30 s"));
                thread::sleep(Duration::from_secs(30));
                continue;
            }
            say("the CLI is gone; starting it again");
            start_host(&wd);
            oauth_chosen = false;
            thread::sleep(Duration::from_secs(5));
        }
        sync_token();
        thread::sleep(Duration::from_secs(5));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_request_is_unwrapped() {
        let c = "<USER_REQUEST>\nReply with exactly: pong\n</USER_REQUEST>\n<ADDITIONAL_METADATA>x";
        assert_eq!(extract_user_request(c), "Reply with exactly: pong");
        assert_eq!(extract_user_request("plain"), "plain");
    }

    #[test]
    fn status_from_records() {
        let user = json!({"type": "USER_INPUT", "status": "DONE"});
        let text = json!({"type": "PLANNER_RESPONSE", "status": "DONE", "content": "done"});
        let none = json!({"type": "PLANNER_RESPONSE", "status": "DONE", "content": "None"});
        let running = json!({"type": "GENERIC", "status": "RUNNING", "content": "tool"});
        assert_eq!(status_of(&[]), "idle");
        assert_eq!(
            status_of(std::slice::from_ref(&user)),
            "busy",
            "a turn with no answer yet"
        );
        assert_eq!(status_of(&[user.clone(), text.clone()]), "idle");
        assert_eq!(
            status_of(&[user.clone(), none.clone()]),
            "busy",
            "no answer text yet"
        );
        assert_eq!(
            status_of(&[user.clone(), text.clone(), user.clone()]),
            "busy"
        );
        assert_eq!(
            status_of(&[user, text, running]),
            "busy",
            "a tool still running"
        );
    }

    #[test]
    fn timestamps() {
        assert_eq!(iso_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(iso_ms("2026-11-29T15:08:44Z"), Some(1_795_964_924_000));
    }

    #[test]
    fn ids_are_stable() {
        assert_eq!(hash_id("a:1"), hash_id("a:1"));
        assert_ne!(hash_id("a:1"), hash_id("a:2"));
        assert_eq!(hash_id("a:1").len(), 32);
    }

    #[test]
    fn transcript_shape() {
        let rs = vec![
            json!({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "created_at": "2026-11-29T15:00:00Z", "content": "<USER_REQUEST>\nhi\n</USER_REQUEST>"}),
            json!({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "created_at": "2026-11-29T15:00:01Z", "content": "hello", "thinking": "thinking", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "ls"}}]}),
        ];
        let out = convert("conv", Path::new("/w"), &rs, "gemini-4-neon-high");
        assert_eq!(out[0]["type"], "user");
        assert_eq!(out[0]["message"]["content"][0]["text"], "hi");
        assert_eq!(out[1]["type"], "assistant");
        assert_eq!(out[1]["harness"], "antigravity");
        assert_eq!(out[1]["message"]["content"][1]["type"], "text");
        assert_eq!(out[1]["message"]["content"][2]["type"], "tool_use");
        assert_eq!(out[1]["parentUuid"], out[0]["uuid"]);
        assert_eq!(out.last().unwrap()["type"], "ai-title");
    }

    #[test]
    fn slug_replaces_non_alnum() {
        assert_eq!(
            slug(Path::new("/home/claude/workspace/claude-env")),
            "-home-claude-workspace-claude-env"
        );
    }

    #[test]
    fn expand_imports_and_utf8_truncation() {
        let dir = std::env::temp_dir().join(format!("agy-rules-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("AGENTS.md"), "top\n@sub/AGENTS.md\n").unwrap();
        fs::write(dir.join("sub/AGENTS.md"), "rule → ok\n@lessons.md\n").unwrap();
        fs::write(dir.join("sub/lessons.md"), "lesson\n").unwrap();
        let mut out = String::new();
        let mut seen = Vec::new();
        let expanded = expand_imports(&dir.join("AGENTS.md"), 0, &mut seen, &mut out);
        assert!(expanded);
        assert!(out.contains("top\n"));
        assert!(out.contains("rule → ok\n"));
        assert!(out.contains("lesson\n"));
        let mut utf8 = "a→b".to_string(); // '→' is 3 bytes at indices 1..4
        truncate_utf8(&mut utf8, 2);
        assert_eq!(utf8, "a");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn proc_stat_parses_state_and_ppid() {
        assert_eq!(
            proc_stat_state_ppid("132 (agy) Z 1 132 132 0 -1"),
            Some(('Z', 1))
        );
        assert_eq!(
            proc_stat_state_ppid("161 (agy) S 160 161 160 34817"),
            Some(('S', 160))
        );
        assert_eq!(
            proc_stat_state_ppid("999 (foo (bar)) R 161 999"),
            Some(('R', 161))
        );
        assert_eq!(proc_stat_state_ppid("malformed"), None);
    }
}
