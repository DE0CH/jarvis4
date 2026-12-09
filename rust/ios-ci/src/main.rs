//! ios-ci: the app's CI stand-ins on the runner (ios.yml, transitions.yml;
//! it replaces ios/ci/standins.sh). Everything is the run's own and throwaway.
//!
//!   ios-ci standins W         the stand-ins of the app's tests, all on 127.0.0.1:
//!       - a box key and a setup key (ios/ci/standin.py keys); their public halves served at :18099 in place of GitHub
//!         (the CI build only, KeySource.swift);
//!       - the backup bucket on rclone's S3 server at :18098 (it checks SigV4), seeded with infra/setup.py's own code,
//!         encrypted to the public TEST master key; read keys in W/s3.env (ACCESS_KEY=/SECRET_KEY=), which the router
//!         gets as BACKUP_READ_* (W/router-backup.env); every bucket's objects also in W/backups.json; the seeded
//!         bucket kept (W/s3-seeded) for `ios-ci s3-fresh W`;
//!       - the core (fakefly) and router binaries at W/core and W/router. Unless NO_CORE=1 the core (:8090, empty) and
//!         a router (:18080, or ROUTER_PORT; reading the stand-in bucket) are started.
//!   ios-ci s3-fresh W         the stand-in bucket back to its seeded state (each walkthrough attempt starts from it)
//!   ios-ci core-loop W LOG    the core, started again whenever it ends (a wipe ends the core and Kubernetes starts a
//!                             new, empty one in production); its output appended to LOG
//!
//!   ios-ci rostervec | vectors | fakekernel   the kernel's side of the app's tests (kernel.rs)

use anyhow::{Context, Result, anyhow, bail};
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const CORE: &str = "127.0.0.1:8090";
const S3: &str = "127.0.0.1:18098";
const KEYS: &str = "127.0.0.1:18099";
/// the stand-ins' machines' router address (no machine ever dials it: fakefly)
const STANDIN_MURL: &str = "http://ci-router._peer.internal:8081";

mod kernel;

fn main() {
    let mut a: Vec<String> = std::env::args().collect();
    // run as `rostervec` (a link to this binary: the Swift test runs it with rostervec's args alone)
    if Path::new(&a[0])
        .file_name()
        .is_some_and(|n| n == "rostervec")
    {
        a[0] = "rostervec".into();
    } else {
        a.remove(0);
    }
    let s: Vec<&str> = a.iter().map(String::as_str).collect();
    let res = match s.as_slice() {
        ["rostervec", rest @ ..] => kernel::rostervec(rest),
        ["vectors"] => kernel::vectors(),
        ["fakekernel", addr] => kernel::fakekernel(addr, None),
        ["fakekernel", addr, router] => kernel::fakekernel(addr, Some(router)),
        ["kernel-bridge", addr, secrets_bin, keys_dir] => {
            kernel::kernel_bridge(addr, Path::new(secrets_bin), Path::new(keys_dir))
        }
        ["standins", w] => standins(Path::new(w)),
        ["s3-fresh", w] => s3_fresh(Path::new(w)),
        ["core-loop", w, log] => core_loop(Path::new(w), Path::new(log), STANDIN_MURL),
        ["core-loop", w, log, murl] => core_loop(Path::new(w), Path::new(log), murl),
        _ => Err(anyhow!(
            "usage: ios-ci standins W | s3-fresh W | core-loop W LOG [MACHINE_URL] | \
             rostervec [-open ROOTPUB] | vectors | fakekernel ADDR [ROUTER]"
        )),
    };
    if let Err(e) = res {
        eprintln!("ios-ci: {e:#}");
        std::process::exit(1);
    }
}

/// the repository's root (this binary is built and run from a checkout: rust/target/…/ios-ci)
fn root() -> Result<PathBuf> {
    let out = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .output()?;
    if !out.status.success() {
        bail!("not in the repository");
    }
    Ok(PathBuf::from(String::from_utf8_lossy(&out.stdout).trim()))
}

fn run(c: &mut Command, what: &str) -> Result<()> {
    let st = c.status().with_context(|| what.to_string())?;
    if !st.success() {
        bail!("{what}: {st}");
    }
    Ok(())
}

fn output(c: &mut Command, what: &str) -> Result<String> {
    let o = c.output().with_context(|| what.to_string())?;
    if !o.status.success() {
        bail!(
            "{what}: {} {}",
            o.status,
            String::from_utf8_lossy(&o.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
}

/// a process left running after this one ends (its own process group, no stdin), its pid in pidfile
fn detach(c: &mut Command, log: &Path, pidfile: Option<&Path>) -> Result<u32> {
    let f = fs::OpenOptions::new().create(true).append(true).open(log)?;
    let child = c
        .stdin(Stdio::null())
        .stdout(f.try_clone()?)
        .stderr(f)
        .process_group(0)
        .spawn()?;
    if let Some(p) = pidfile {
        fs::write(p, child.id().to_string())?;
    }
    Ok(child.id())
}

fn have(tool: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {tool}")])
        .stdout(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn brew(tool: &str) -> Result<()> {
    if !have(tool) {
        run(
            Command::new("brew").args(["install", tool]),
            &format!("brew install {tool}"),
        )?;
    }
    Ok(())
}

/// GET url answers 2xx within secs
fn up(url: &str, secs: u64) -> bool {
    let c = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(2))
        .build();
    let Ok(c) = c else { return false };
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if c.get(url).send().is_ok_and(|r| r.status().is_success()) {
            return true;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    false
}

/// any answer at all (rclone's S3 root answers 403 to an unsigned GET)
fn answers(url: &str, secs: u64) -> bool {
    let Ok(c) = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
    else {
        return false;
    };
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if c.get(url).send().is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    false
}

fn tail(p: &Path, n: usize) -> String {
    let s = fs::read_to_string(p).unwrap_or_default();
    let lines: Vec<&str> = s.lines().collect();
    lines[lines.len().saturating_sub(n)..].join("\n")
}

fn hex_secret() -> String {
    (0..16)
        .map(|_| format!("{:02x}", rand::random::<u8>()))
        .collect()
}

/// a venv with what ios/ci/standin.py and infra/setup.py import → its python
fn venv(w: &Path) -> Result<PathBuf> {
    run(
        Command::new("python3")
            .args(["-m", "venv"])
            .arg(w.join("venv")),
        "python3 -m venv",
    )?;
    let py = w.join("venv/bin/python");
    run(
        Command::new(w.join("venv/bin/pip")).args(["-q", "install", "cryptography", "boto3"]),
        "pip install",
    )?;
    Ok(py)
}

fn standin_keys(py: &Path, root: &Path, w: &Path) -> Result<()> {
    run(
        Command::new(py)
            .arg("-B")
            .arg(root.join("ios/ci/standin.py"))
            .arg("keys")
            .arg(w),
        "standin.py keys",
    )
}

/// the S3 stand-in serving W/s3 with these keys
fn rclone(w: &Path, access: &str, secret: &str) -> Result<()> {
    detach(
        Command::new("rclone")
            .args(["serve", "s3", "--addr", S3, "--auth-key"])
            .arg(format!("{access},{secret}"))
            .arg(w.join("s3")),
        &w.join("s3.log"),
        Some(&w.join("s3.pid")),
    )?;
    Ok(())
}

/// the core (fakefly for the stand-ins) and the router of this commit (rust/router, as its image builds it)
fn build(root: &Path, w: &Path, fakefly: bool) -> Result<()> {
    let mut go = Command::new("go");
    go.arg("build");
    if fakefly {
        go.args(["-tags", "fakefly"]);
    }
    run(
        go.arg("-o")
            .arg(w.join("core"))
            .arg(".")
            .current_dir(root.join("core")),
        "building the core",
    )?;
    run(
        Command::new("cargo")
            .args([
                "build",
                "--profile",
                "router",
                "--locked",
                "-p",
                "jarvis-router",
            ])
            .current_dir(root.join("rust")),
        "building the router",
    )?;
    let target = std::env::var("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| root.join("rust/target"));
    fs::copy(target.join("router/router"), w.join("router")).context("the router binary")?;
    Ok(())
}

/// a fresh database on the throwaway Postgres (infra/test-postgres.sh) → its URL
fn fresh_db(root: &Path, name: &str) -> Result<String> {
    output(
        Command::new("bash")
            .arg(root.join("infra/test-postgres.sh"))
            .args(["fresh", name]),
        "infra/test-postgres.sh fresh",
    )
}

fn env_file(p: &Path) -> Vec<(String, String)> {
    fs::read_to_string(p)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            l.split_once('=')
                .map(|(k, v)| (k.to_string(), v.to_string()))
        })
        .collect()
}

fn standins(w: &Path) -> Result<()> {
    let root = root()?;
    fs::create_dir_all(w)?;
    let py = venv(w)?;
    brew("rclone")?;
    standin_keys(&py, &root, w)?;
    let secret = hex_secret();
    fs::write(
        w.join("s3.env"),
        format!("ACCESS_KEY=ciaccess\nSECRET_KEY={secret}\n"),
    )?;
    fs::create_dir_all(w.join("s3"))?;
    rclone(w, "ciaccess", &secret)?;
    detach(
        Command::new(&py)
            .args(["-m", "http.server", "--bind", "127.0.0.1", "--directory"])
            .arg(w.join("keys"))
            .arg("18099"),
        &w.join("keys-server.log"),
        None,
    )?;
    if !answers(&format!("http://{S3}/"), 30) || !up(&format!("http://{KEYS}/box.pub"), 30) {
        bail!("the S3 stand-in or the keys' server didn't come up");
    }
    run(
        Command::new(&py)
            .arg("-B")
            .arg(root.join("ios/ci/standin.py"))
            .arg("seed")
            .arg(w)
            .env("HETZNER_S3_ENDPOINT", format!("http://{S3}"))
            .env("HETZNER_S3_REGION", "fsn1")
            .env("HETZNER_S3_ACCESS_KEY", "ciaccess")
            .env("HETZNER_S3_SECRET_KEY", &secret),
        "standin.py seed",
    )?;
    // the seeded bucket, kept: a bucket a failed attempt left behind holds that attempt's backups and the router's
    // line state, which names the fake Fly's machine ids; the next attempt's fresh core numbers its machines from
    // fake000001 again, so the Recover that brings that line state back makes the core refuse to certify the new
    // session ("not a started machine without a line")
    let seeded = w.join("s3-seeded");
    let _ = fs::remove_dir_all(&seeded);
    copy_dir(&w.join("s3"), &seeded)?;
    build(&root, w, true)?;
    fs::write(
        w.join("router-backup.env"),
        format!(
            "BACKUP_READ_ACCESS_KEY=ciaccess\nBACKUP_READ_SECRET_KEY={secret}\nBACKUP_ENDPOINT=http://{S3}\nBACKUP_BUCKET=jarvis2-backup-ci\n"
        ),
    )?;
    if std::env::var("NO_CORE").as_deref() == Ok("1") {
        return Ok(());
    }
    detach(
        Command::new(w.join("core"))
            .env("BOX_KEY_FILE", w.join("box-key.pem"))
            .env("MACHINE_URL", STANDIN_MURL)
            .env("ADDR", CORE),
        &w.join("core.log"),
        Some(&w.join("core.pid")),
    )?;
    if !up(&format!("http://{CORE}/identity"), 30) {
        bail!(
            "the core didn't come up:\n{}",
            tail(&w.join("core.log"), 20)
        );
    }
    fs::create_dir_all(w.join("router-data"))?;
    fs::write(
        w.join("policy.json"),
        r#"{"harnesses":{"antigravity":{"stores":["antigravity-auth"]}}}"#,
    )?;
    let db = fresh_db(&root, "router_standins")?;
    let port: u16 = std::env::var("ROUTER_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(18080);
    let mut c = Command::new(w.join("router"));
    c.envs(env_file(&w.join("router-backup.env")))
        .env("DATABASE_URL", db)
        .env("ROUTER_THROWAWAY", "1")
        .env("NO_ACCESS", "1")
        .env("CORE_URL", format!("http://{CORE}"))
        .env("DATA_DIR", w.join("router-data"))
        .env("POLICY_FILE", w.join("policy.json"))
        .env("TASKS_DIR", root.join("tasks"))
        .env("ADDR", format!("127.0.0.1:{port}"))
        .env("MACHINE_ADDR", format!("127.0.0.1:{}", port + 1));
    detach(&mut c, &w.join("router.log"), Some(&w.join("router.pid")))?;
    if !up(&format!("http://127.0.0.1:{port}/api/state"), 30) {
        bail!(
            "the router didn't come up:\n{}",
            tail(&w.join("router.log"), 20)
        );
    }
    println!("core and router up");
    Ok(())
}

fn copy_dir(from: &Path, to: &Path) -> Result<()> {
    fs::create_dir_all(to)?;
    for e in fs::read_dir(from)? {
        let e = e?;
        let t = to.join(e.file_name());
        if e.file_type()?.is_dir() {
            copy_dir(&e.path(), &t)?;
        } else {
            fs::copy(e.path(), t)?;
        }
    }
    Ok(())
}

fn kill_pidfile(p: &Path) {
    if let Ok(pid) = fs::read_to_string(p) {
        let pid = pid.trim();
        if !pid.is_empty() {
            let _ = Command::new("kill").arg(pid).stderr(Stdio::null()).status();
        }
    }
}

/// rclone stopped (it caches the directory), the seeded files put back, started again with the same keys
fn s3_fresh(w: &Path) -> Result<()> {
    let env = env_file(&w.join("s3.env"));
    let get = |k: &str| {
        env.iter()
            .find(|(x, _)| x == k)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    kill_pidfile(&w.join("s3.pid"));
    std::thread::sleep(Duration::from_secs(1));
    let _ = fs::remove_dir_all(w.join("s3"));
    copy_dir(&w.join("s3-seeded"), &w.join("s3"))?;
    rclone(w, &get("ACCESS_KEY"), &get("SECRET_KEY"))?;
    if !answers(&format!("http://{S3}/"), 30) {
        bail!("the stand-in bucket didn't come back");
    }
    Ok(())
}

/// the core, started again whenever it ends; runs until killed
fn core_loop(w: &Path, log: &Path, murl: &str) -> Result<()> {
    loop {
        let f = fs::OpenOptions::new().create(true).append(true).open(log)?;
        let _ = Command::new(w.join("core"))
            .env("BOX_KEY_FILE", w.join("box-key.pem"))
            .env("MACHINE_URL", murl)
            .env("ADDR", CORE)
            .stdin(Stdio::null())
            .stdout(f.try_clone()?)
            .stderr(f)
            .status();
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_files_and_secrets() {
        let d = std::env::temp_dir().join(format!("ios-ci-{}", std::process::id()));
        let _ = fs::create_dir_all(&d);
        let p = d.join("s3.env");
        let _ = fs::write(&p, "ACCESS_KEY=a\nSECRET_KEY=b=c\n");
        assert_eq!(
            env_file(&p),
            vec![
                ("ACCESS_KEY".into(), "a".into()),
                ("SECRET_KEY".into(), "b=c".into())
            ]
        );
        let s = hex_secret();
        assert!(s.len() == 32 && s.chars().all(|c| c.is_ascii_hexdigit()));
        let _ = fs::remove_dir_all(&d);
    }
}
