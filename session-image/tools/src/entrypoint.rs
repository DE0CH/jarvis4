//! session-entrypoint (user claude; the keeper starts it on every start of the harness, rust/machine/src/keeper.rs
//! BASE_ENTRY): the session's own steps before its harness, then `exec harness-claude.sh <working dir>`.
//!
//! The environment it reads (the machine's env, built by jarvis-machine boot):
//!   CLAUDE_CREDENTIALS       ~/.claude/.credentials.json (OAuth; enables remote-control)
//!   CLAUDE_ACCOUNT           a minimal ~/.claude.json (oauthAccount + userID), optional
//!   SESSION_REPOS            comma-separated git URLs cloned into ~/workspace
//!   SESSION_CONTENT          comma-separated content stores, pulled into ~/content/<store>/ (content-sync)
//!   SESSION_SECRET_CONFLICTS the keys several selected stores set differently (one value won at random)
//!   JARVIS_HARNESS_START     which start of the harness this is on this machine (1, 2, …): a restart (> 1) skips the
//!                            one-time steps (the Claude login and account, which the supervisor keeps current; the
//!                            content stores, which may hold unpushed changes; ssh and the on-start hooks, still up)
//!   SESSION_API_TOKEN, JARVIS_URL, SESSION_ID / FLY_MACHINE_ID, CF_ACCESS_CLIENT_ID/SECRET  the repo bundles' download
//! The harness's own settings (SESSION_HARNESS, SESSION_PROMPT, SESSION_MODEL, …) are harness-claude.sh's.
//! Its lines go to the session's log, so each starts with `[entrypoint] `.

use serde_json::{Map, Value};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

pub const TAG: &str = "[entrypoint]";
const HOME: &str = "/home/claude";

fn say(msg: &str) {
    println!("{TAG} {msg}");
    let _ = std::io::stdout().flush();
}

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_default()
}

/// A repo's directory name: the URL's last part without `.git`.
pub fn repo_name(url: &str) -> String {
    let base = url
        .trim()
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or("");
    base.strip_suffix(".git").unwrap_or(base).to_string()
}

/// ~/.claude.json: what is there (the predecessor's, restored with the snapshot) with the account over it and the fixed
/// flags last; the machine id stays the restored one (the same Remote Control target), else `fresh_mid`.
pub fn claude_json(existing: Option<Value>, account: &str, fresh_mid: &str) -> Value {
    let mut out = match existing {
        Some(Value::Object(m)) => m,
        _ => Map::new(),
    };
    let mid = out
        .get("machineID")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| fresh_mid.to_string());
    if let Ok(Value::Object(acc)) =
        serde_json::from_str::<Value>(if account.is_empty() { "{}" } else { account })
    {
        out.extend(acc);
    }
    for (k, v) in [
        ("machineID", Value::String(mid)),
        ("hasCompletedOnboarding", Value::Bool(true)),
        ("hasUsedRemoteControl", Value::Bool(true)),
        ("bypassPermissionsModeAccepted", Value::Bool(true)),
        ("autoUpdates", Value::Bool(false)),
    ] {
        out.insert(k.to_string(), v);
    }
    Value::Object(out)
}

/// The working directory: the one repo when the workspace holds exactly one directory, else the workspace.
pub fn working_dir(ws: &Path, dirs: &[PathBuf]) -> PathBuf {
    if dirs.len() == 1 {
        dirs[0].clone()
    } else {
        ws.to_path_buf()
    }
}

fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    fs::write(path, text)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

/// Started in its own session, detached from the harness (`setsid nohup … &`).
fn detach(cmd: &mut Command, log: &Path) -> std::io::Result<()> {
    let out = fs::File::create(log)?;
    let err = out.try_clone()?;
    cmd.stdin(Stdio::null()).stdout(out).stderr(err);
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            libc::signal(libc::SIGHUP, libc::SIG_IGN);
            Ok(())
        });
    }
    cmd.spawn().map(|_| ())
}

/// The repo's bundle from Jarvis (three tries, 5 min each).
fn download_bundle(name: &str, to: &Path) -> Result<(), String> {
    let url = format!(
        "{}/api/sessions/{}/repos/{name}/bundle",
        env("JARVIS_URL").trim_end_matches('/'),
        if env("SESSION_ID").is_empty() {
            env("FLY_MACHINE_ID")
        } else {
            env("SESSION_ID")
        }
    );
    let mut last = String::new();
    for _ in 0..3 {
        let res = ureq::get(&url)
            .timeout(Duration::from_secs(300))
            .set(
                "Authorization",
                &format!("Bearer {}", env("SESSION_API_TOKEN")),
            )
            .set("User-Agent", "claude-session-entrypoint/1")
            .set("CF-Access-Client-Id", &env("CF_ACCESS_CLIENT_ID"))
            .set("CF-Access-Client-Secret", &env("CF_ACCESS_CLIENT_SECRET"))
            .call();
        match res {
            Ok(r) => {
                let mut f = fs::File::create(to).map_err(|e| e.to_string())?;
                match std::io::copy(&mut r.into_reader(), &mut f) {
                    Ok(_) => return Ok(()),
                    Err(e) => last = e.to_string(),
                }
            }
            Err(e) => last = e.to_string(),
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    let _ = fs::remove_file(to);
    Err(last)
}

fn nonempty(p: &Path) -> bool {
    fs::metadata(p).map(|m| m.len() > 0).unwrap_or(false)
}

fn git(args: &[&str]) -> std::io::Result<std::process::Output> {
    Command::new("git").args(args).stdin(Stdio::null()).output()
}

/// Marker appended to `ws/AGENTS.md` when `claude-env` is mounted read-only at `/opt/claude-env`.
const BAKED_CLAUDE_ENV_MARKER: &str = "<!-- jarvis:baked-claude-env -->";
const BAKED_CLAUDE_ENV_ROOT: &str = "/opt/claude-env";
const BAKED_CLAUDE_ENV_LINKS: [&str; 4] = [".claude", "scripts", "lessons", "lessons.md"];

/// True when `name` is `claude-env`, the workspace does not already have a cloned `claude-env/.git`,
/// and the image carries a baked copy at `<seed_root>/claude-env/.git`. Reading `/opt/claude-env` in
/// place avoids writing 1,000+ files onto JuiceFS on every brand-new session boot.
pub fn use_baked_claude_env_in_place(name: &str, seed_root: &Path, dir: &Path) -> bool {
    name == "claude-env"
        && !dir.join(".git").is_dir()
        && seed_root.join("claude-env").join(".git").is_dir()
}

fn is_symlink_to_prefix(path: &Path, prefix: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
        && fs::read_link(path)
            .map(|target| target.starts_with(prefix))
            .unwrap_or(false)
}

fn ensure_baked_symlink(link: &Path, target: &Path, baked_root: &Path) -> std::io::Result<()> {
    if !target.exists() {
        return Ok(());
    }
    match fs::symlink_metadata(link) {
        Ok(m) if m.file_type().is_symlink() => {
            if fs::read_link(link).ok().as_deref() == Some(target) {
                return Ok(());
            }
            if is_symlink_to_prefix(link, baked_root) {
                fs::remove_file(link)?;
            } else {
                return Ok(());
            }
        }
        Ok(_) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    std::os::unix::fs::symlink(target, link)
}

fn render_baked_agents_md(baked_root: &Path) -> Option<String> {
    let base = fs::read_to_string(baked_root.join("AGENTS.md")).ok()?;
    Some(format!(
        "{}\n\n---\n\n> **Workspace note:** `DE0CH/claude-env` is mounted read-only at `{}` (with `.claude/`, `scripts/`, and `lessons/` linked into `/workspace` for fast boot). To edit and commit changes to `DE0CH/claude-env`, clone it into a working directory (e.g. `git clone https://github.com/DE0CH/claude-env.git /tmp/claude-env`).\n{BAKED_CLAUDE_ENV_MARKER}\n",
        base.trim_end(),
        baked_root.display()
    ))
}

/// Wire baked `claude-env` into `ws` with a handful of metadata ops instead of copying 1,000+ files
/// onto the workspace volume.
///
/// - When `other_repos` is empty: link `.claude`, `scripts`, `lessons`, `lessons.md` directly into
///   `ws` and write `ws/AGENTS.md` with the standing rules + pointer to `DE0CH/claude-env`.
/// - When `other_repos` is non-empty: link `ws/claude-env` -> `baked_root` (removing any stale
///   single-repo links) so `workspace-layer` merges `claude-env` with the other repos cleanly.
pub fn wire_baked_claude_env(
    ws: &Path,
    baked_root: &Path,
    has_other_repos: bool,
) -> Result<(), String> {
    if has_other_repos {
        for entry in BAKED_CLAUDE_ENV_LINKS {
            let p = ws.join(entry);
            if is_symlink_to_prefix(&p, baked_root) {
                let _ = fs::remove_file(&p);
            }
        }
        ensure_baked_symlink(&ws.join("claude-env"), baked_root, baked_root)
            .map_err(|e| format!("linking claude-env: {e}"))?;
        return Ok(());
    }
    let ce = ws.join("claude-env");
    if is_symlink_to_prefix(&ce, baked_root) {
        let _ = fs::remove_file(&ce);
    }
    for entry in BAKED_CLAUDE_ENV_LINKS {
        ensure_baked_symlink(&ws.join(entry), &baked_root.join(entry), baked_root)
            .map_err(|e| format!("linking {entry}: {e}"))?;
    }
    if let Some(md) = render_baked_agents_md(baked_root) {
        let dst = ws.join("AGENTS.md");
        let overwrite = match fs::read_to_string(&dst) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Ok(existing) => existing.contains(BAKED_CLAUDE_ENV_MARKER),
            Err(_) => false,
        };
        if overwrite {
            fs::write(&dst, md).map_err(|e| format!("writing {}: {e}", dst.display()))?;
        }
    }
    Ok(())
}

/// Seed `dir` from an image-baked copy at `<seed_root>/<name>` (when `<seed_root>/<name>/.git` exists), pointing
/// `origin` at `url` and fast-forwarding from any locally delivered bundle. Uses parallel `git clone` checkout
/// instead of single-threaded `cp -a`. Returns `true` when seeded.
pub fn seed_repo_from_image(
    seed_root: &Path,
    name: &str,
    url: &str,
    dir: &Path,
    bundle: &Path,
) -> bool {
    let baked = seed_root.join(name);
    if !baked.join(".git").is_dir() {
        return false;
    }
    say(&format!(
        "seeding {name} from baked image {}",
        baked.display()
    ));
    let baked_s = baked.to_string_lossy();
    let d = dir.to_string_lossy();
    let status = git(&[
        "-c",
        "checkout.workers=32",
        "-c",
        "checkout.thresholdForParallelism=1",
        "clone",
        "-q",
        "--no-hardlinks",
        "--template=",
        &baked_s,
        &d,
    ]);
    if !status.is_ok_and(|o| o.status.success()) {
        let _ = fs::remove_dir_all(dir);
        say(&format!(
            "WARN seeding {name} from {} failed; falling back to bundle",
            baked.display()
        ));
        return false;
    }
    let _ = git(&["-C", &d, "remote", "set-url", "origin", url]);
    if nonempty(bundle) {
        let b = bundle.to_string_lossy();
        let _ = git(&[
            "-C",
            &d,
            "fetch",
            "-q",
            &b,
            "+refs/heads/*:refs/remotes/origin/*",
        ]);
        let _ = git(&["-C", &d, "merge", "-q", "--ff-only", "origin/main"]);
    }
    true
}

/// Clones `SESSION_REPOS` into `ws`. Returns `true` when `claude-env` is served in-place from
/// `/opt/claude-env` instead of being copied onto `ws`.
fn clone_repos(ws: &Path, delivery: &Path) -> bool {
    let repos = env("SESSION_REPOS");
    if repos.is_empty() {
        say("SESSION_REPOS is empty: no repo to clone (the session runs in an empty ~/workspace)");
        return false;
    }
    let mut baked_claude_env = false;
    for url in repos.split(',').map(str::trim).filter(|u| !u.is_empty()) {
        let name = repo_name(url);
        let dir = ws.join(&name);
        if dir.join(".git").is_dir() {
            say(&format!(
                "{name} restored from the pause snapshot; not cloning"
            ));
            continue;
        }
        if use_baked_claude_env_in_place(&name, Path::new("/opt"), &dir) {
            say("using baked /opt/claude-env in place (skipping workspace copy)");
            baked_claude_env = true;
            continue;
        }
        let bundle = delivery.join("repos").join(format!("{name}.bundle"));
        if seed_repo_from_image(Path::new("/opt"), &name, url, &dir, &bundle) {
            continue;
        }
        if !nonempty(&bundle)
            && !env("SESSION_API_TOKEN").is_empty()
            && !env("JARVIS_URL").is_empty()
        {
            let _ = fs::create_dir_all(delivery.join("repos"));
            if let Err(e) = download_bundle(&name, &bundle) {
                say(&format!(
                    "WARN could not download the {name} bundle from Jarvis: {e}"
                ));
            }
        }
        if !nonempty(&bundle) {
            say(&format!("WARN no bundle for {name}: not cloned"));
            continue;
        }
        say(&format!("cloning {name} from the Jarvis bundle"));
        let (b, d) = (bundle.to_string_lossy(), dir.to_string_lossy());
        match git(&[
            "-c",
            "checkout.workers=32",
            "-c",
            "checkout.thresholdForParallelism=1",
            "clone",
            "-q",
            "--template=",
            &b,
            &d,
        ]) {
            Ok(o) if o.status.success() => {
                let _ = git(&["-C", &d, "remote", "set-url", "origin", url]);
                // origin/<branch> as the bundle carried them, so `git status` means something
                let _ = git(&[
                    "-C",
                    &d,
                    "fetch",
                    "-q",
                    &b,
                    "+refs/heads/*:refs/remotes/origin/*",
                ]);
            }
            Ok(o) => say(&format!(
                "WARN clone from bundle failed: {name}: {}",
                String::from_utf8_lossy(&[o.stdout, o.stderr].concat()).replace('\n', " ")
            )),
            Err(e) => say(&format!("WARN clone from bundle failed: {name}: {e}")),
        }
    }
    baked_claude_env
}

/// SESSION_CONTENT's stores into ~/content/<store>/, fresh on every first start (unpushed changes from before a pause
/// are gone). A hand-off session (no Jarvis access) has them delivered in ~/.jarvis-delivery/content/ instead.
fn pull_content(home: &Path, delivery: &Path) {
    let _ = fs::remove_dir_all(home.join("content"));
    let _ = fs::remove_dir_all(home.join(".content-sync"));
    if delivery.join("content").is_dir() {
        if fs::rename(delivery.join("content"), home.join("content")).is_ok() {
            let names: Vec<String> = fs::read_dir(home.join("content"))
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .collect();
            say(&format!(
                "content: delivered by Jarvis: {}",
                names.join(" ")
            ));
        }
        return;
    }
    match Command::new("/usr/local/bin/content-sync")
        .args(["pull", "--force"])
        .stdin(Stdio::null())
        .output()
    {
        Ok(o) => {
            for line in String::from_utf8_lossy(&[o.stdout, o.stderr].concat()).lines() {
                say(&format!("content: {line}"));
            }
        }
        Err(e) => say(&format!("content: content-sync did not start: {e}")),
    }
}

pub fn run() -> Result<ExitCode, String> {
    let home = PathBuf::from(HOME);
    // SAFETY: single-threaded here; harness-claude.sh and everything below read HOME
    unsafe { std::env::set_var("HOME", HOME) };
    std::env::set_current_dir(&home).map_err(|e| format!("cd {HOME}: {e}"))?;
    // ~/artifacts: what the session puts there is archived with its transcripts when it is destroyed
    for d in [".claude", "workspace", "artifacts"] {
        let _ = fs::create_dir_all(home.join(d));
    }
    let start: u64 = env("JARVIS_HARNESS_START").parse().unwrap_or(1);
    let restart = start > 1;
    if restart {
        say(&format!(
            "harness start {start} on this machine: the one-time steps are skipped"
        ));
    }

    // Several selected stores setting one key differently: Jarvis picked one at random; the list lets the agent see it.
    let conflicts = home.join(".session-secret-conflicts.json");
    let _ = fs::remove_file(&conflicts);
    let sc = env("SESSION_SECRET_CONFLICTS");
    if !sc.is_empty() {
        let _ = write_private(&conflicts, &format!("{sc}\n"));
        say(&format!(
            "WARN secret-store key conflicts across the selected stores (value chosen at random): see {}",
            conflicts.display()
        ));
    }

    if !restart {
        let creds = env("CLAUDE_CREDENTIALS");
        if !creds.is_empty()
            && let Err(e) = write_private(&home.join(".claude/.credentials.json"), &creds)
        {
            say(&format!("WARN writing the Claude credentials: {e}"));
        }
        let p = home.join(".claude.json");
        let existing = fs::read_to_string(&p)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok());
        let fresh = fs::read_to_string("/proc/sys/kernel/random/uuid")
            .unwrap_or_default()
            .trim()
            .replace('-', "");
        let v = claude_json(existing, &env("CLAUDE_ACCOUNT"), &fresh);
        if let Err(e) = fs::write(&p, v.to_string()) {
            say(&format!("WARN writing ~/.claude.json: {e}"));
        }
    }

    // Repos come from Jarvis as git bundles (Jarvis fetches them with its own GitHub token); origin then points at
    // the real URL, so pushing works with the session's deploy key.
    let ws = home.join("workspace");
    let delivery = home.join(".jarvis-delivery");
    let baked_claude_env = clone_repos(&ws, &delivery);
    if !restart && !env("SESSION_CONTENT").is_empty() {
        pull_content(&home, &delivery);
    }
    let _ = fs::remove_dir_all(&delivery);

    let baked_root = Path::new(BAKED_CLAUDE_ENV_ROOT);
    let mut dirs: Vec<PathBuf> = fs::read_dir(&ws)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && !p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with('.'))
                && !(baked_claude_env && is_symlink_to_prefix(p, baked_root))
        })
        .collect();
    dirs.sort();
    let wd = if baked_claude_env {
        let has_other_repos = dirs.iter().any(|p| p.join(".git").exists());
        if let Err(e) = wire_baked_claude_env(&ws, baked_root, has_other_repos) {
            say(&format!("WARN wiring baked claude-env: {e}"));
        }
        if has_other_repos && let Err(e) = crate::workspace_layer::write(&ws) {
            say(&format!("WARN the workspace layer: {e}"));
        }
        ws.clone()
    } else {
        let wd = working_dir(&ws, &dirs);
        // Several repos: Claude Code / Antigravity find AGENTS.md, skills, settings and hooks only in the cwd and its
        // ancestors, so the workspace gets a layer linking to every repo's own, rewritten on every start
        if wd == ws
            && dirs.len() > 1
            && let Err(e) = crate::workspace_layer::write(&ws)
        {
            say(&format!("WARN the workspace layer: {e}"));
        }
        wd
    };

    if !restart {
        // Deyao's ssh (sshd + the session's <id>-ssh tunnel), once per machine, so a harness restart leaves it up
        if let Err(e) = detach(
            &mut Command::new("/usr/local/bin/jarvis-ssh"),
            &home.join(".jarvis-ssh.log"),
        ) {
            say(&format!("WARN jarvis-ssh did not start: {e}"));
        }
        // Servers a session started die with a pause: executables in ~/artifacts/on-start/ come back with the snapshot
        // and are started here, in the working directory, each logging to <file>.log beside it
        let mut hooks: Vec<PathBuf> = fs::read_dir(home.join("artifacts/on-start"))
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file() && fs::metadata(p).is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
            })
            .collect();
        hooks.sort();
        for f in hooks {
            let log = PathBuf::from(format!("{}.log", f.display()));
            match detach(Command::new(&f).current_dir(&wd), &log) {
                Ok(()) => say(&format!("on-start hook: {}", f.display())),
                Err(e) => say(&format!("WARN on-start hook {}: {e}", f.display())),
            }
        }
    }

    // a harness whose launcher is a jarvis-tools subcommand runs it directly; every other harness goes through
    // harness-claude.sh's dispatcher (Deyao, 2026-11-29: shell scripts are banned, so the new one is Rust)
    let launcher = if std::env::var("SESSION_HARNESS").unwrap_or_default() == "antigravity" {
        "/usr/local/bin/harness-antigravity"
    } else {
        "/usr/local/bin/harness-claude.sh"
    };
    let err = Command::new(launcher).arg(&wd).exec();
    Err(format!("exec {launcher}: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn repo_names() {
        assert_eq!(
            repo_name(" https://github.com/DE0CH/claude-env.git "),
            "claude-env"
        );
        assert_eq!(repo_name("https://github.com/DE0CH/aviary"), "aviary");
    }

    #[test]
    fn claude_json_keeps_the_restored_machine_id_and_fields() {
        let v = claude_json(
            Some(json!({"machineID": "old", "projects": {"/x": {}}, "autoUpdates": true})),
            r#"{"oauthAccount": {"emailAddress": "a@b"}, "userID": "u"}"#,
            "fresh",
        );
        assert_eq!(v["machineID"], "old");
        assert_eq!(v["projects"], json!({"/x": {}}));
        assert_eq!(v["oauthAccount"]["emailAddress"], "a@b");
        assert_eq!(v["autoUpdates"], false);
        assert_eq!(v["hasCompletedOnboarding"], true);
    }

    #[test]
    fn claude_json_on_a_new_machine() {
        let v = claude_json(None, "not json", "fresh");
        assert_eq!(v["machineID"], "fresh");
        assert_eq!(v["bypassPermissionsModeAccepted"], true);
    }

    #[test]
    fn one_directory_is_the_working_directory() {
        let ws = Path::new("/w");
        assert_eq!(working_dir(ws, &[ws.join("r")]), ws.join("r"));
        assert_eq!(working_dir(ws, &[]), ws);
        assert_eq!(working_dir(ws, &[ws.join("a"), ws.join("b")]), ws);
    }

    #[test]
    fn seed_repo_from_image_clones_baked_git_repo_and_sets_origin() {
        let tmp = std::env::temp_dir().join(format!("jarvis-seed-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let seed_root = tmp.join("opt");
        let baked = seed_root.join("demo-repo");
        fs::create_dir_all(&baked).unwrap();
        assert!(
            git(&["-C", &baked.to_string_lossy(), "init", "-q"])
                .unwrap()
                .status
                .success()
        );
        assert!(
            git(&[
                "-C",
                &baked.to_string_lossy(),
                "remote",
                "add",
                "origin",
                "https://old.example/x.git"
            ])
            .unwrap()
            .status
            .success()
        );
        fs::write(baked.join("AGENTS.md"), "rules").unwrap();
        assert!(
            git(&["-C", &baked.to_string_lossy(), "add", "AGENTS.md"])
                .unwrap()
                .status
                .success()
        );
        assert!(
            git(&[
                "-C",
                &baked.to_string_lossy(),
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-q",
                "-m",
                "init"
            ])
            .unwrap()
            .status
            .success()
        );

        let dst = tmp.join("ws/demo-repo");
        fs::create_dir_all(dst.parent().unwrap()).unwrap();
        let no_bundle = tmp.join("none.bundle");
        assert!(seed_repo_from_image(
            &seed_root,
            "demo-repo",
            "https://example.test/DE0CH/demo-repo.git",
            &dst,
            &no_bundle
        ));
        assert!(dst.join(".git").is_dir());
        assert_eq!(fs::read_to_string(dst.join("AGENTS.md")).unwrap(), "rules");
        let origin = git(&[
            "-C",
            &dst.to_string_lossy(),
            "config",
            "--get",
            "remote.origin.url",
        ])
        .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&origin.stdout).trim(),
            "https://example.test/DE0CH/demo-repo.git"
        );

        // Absent baked repo returns false without touching dst.
        assert!(!seed_repo_from_image(
            &seed_root,
            "other-repo",
            "https://github.com/DE0CH/other.git",
            &tmp.join("ws/other"),
            &no_bundle
        ));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn baked_claude_env_wires_in_place_without_copying() {
        let tmp = std::env::temp_dir().join(format!("jarvis-baked-ce-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let seed_root = tmp.join("opt");
        let baked = seed_root.join("claude-env");
        fs::create_dir_all(baked.join(".git")).unwrap();
        fs::create_dir_all(baked.join(".claude/skills")).unwrap();
        fs::create_dir_all(baked.join("scripts")).unwrap();
        fs::create_dir_all(baked.join("lessons")).unwrap();
        fs::write(baked.join("AGENTS.md"), "# Standing rules\n").unwrap();
        fs::write(baked.join("lessons.md"), "# Index\n").unwrap();

        let ws = tmp.join("ws");
        fs::create_dir_all(&ws).unwrap();

        // Eligible when claude-env is baked and not already cloned in workspace.
        assert!(use_baked_claude_env_in_place(
            "claude-env",
            &seed_root,
            &ws.join("claude-env")
        ));
        assert!(!use_baked_claude_env_in_place(
            "other",
            &seed_root,
            &ws.join("other")
        ));

        // Single-repo wiring links .claude/scripts/lessons and writes AGENTS.md with pointer note.
        wire_baked_claude_env(&ws, &baked, false).unwrap();
        assert_eq!(
            fs::read_link(ws.join(".claude")).unwrap(),
            baked.join(".claude")
        );
        assert_eq!(
            fs::read_link(ws.join("scripts")).unwrap(),
            baked.join("scripts")
        );
        let agents = fs::read_to_string(ws.join("AGENTS.md")).unwrap();
        assert!(agents.contains("# Standing rules"));
        assert!(agents.contains("DE0CH/claude-env"));
        assert!(agents.contains(BAKED_CLAUDE_ENV_MARKER));
        assert!(!ws.join("claude-env").exists());

        // Multi-repo wiring switches to ws/claude-env symlink and cleans up single-repo links.
        wire_baked_claude_env(&ws, &baked, true).unwrap();
        assert_eq!(fs::read_link(ws.join("claude-env")).unwrap(), baked);
        assert!(fs::symlink_metadata(ws.join("scripts")).is_err());

        // Existing cloned claude-env/.git disables baked in-place mode (preserves resumed sessions).
        fs::remove_file(ws.join("claude-env")).unwrap();
        fs::create_dir_all(ws.join("claude-env/.git")).unwrap();
        assert!(!use_baked_claude_env_in_place(
            "claude-env",
            &seed_root,
            &ws.join("claude-env")
        ));
        let _ = fs::remove_dir_all(&tmp);
    }
}
