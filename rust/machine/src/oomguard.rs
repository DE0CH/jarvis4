//! Memory for the control plane (DECISIONS 221; Deyao, 2026-10-22: "only the supervisor needs to be protected, the rest
//! dont matter", "The point is to keep control plane alive so we still can send restart command and also terminal grant
//! to rescue"). Three guards:
//!
//!   - The session's memory cgroup: at boot the keeper makes the session cgroup with its limit = MemTotal - 640 MB, and
//!     `unprotected` moves itself into it before it drops to user claude, so everything the session runs is charged
//!     there. At the limit the kernel reclaims and OOM-kills inside the cgroup only.
//!   - The rescue cgroup: `unprotected --rescue` (a grant's exec, the status and screen readers) joins the rescue cgroup
//!     instead, with its own limit, so a rescue command runs with memory to spare on a machine the session has filled.
//!   - The supervisor's own pages pinned: the keeper and supervisor-core each mlockall(MCL_CURRENT|MCL_FUTURE|
//!     MCL_ONFAULT) (with RLIMIT_MEMLOCK raised, as root). Locks aren't inherited across fork/exec.
//!
//! Fly's guest kernel has cgroup v1 (/sys/fs/cgroup/memory); an AWS instance runs Flatcar, whose /sys/fs/cgroup is the
//! unified cgroup v2 hierarchy: there the two cgroups are /sys/fs/cgroup/jarvis-session and jarvis-rescue, the limit is
//! memory.max, and the root's cgroup.subtree_control gets +memory first.

use crate::memory::{Proc, processes, read_memory, signal_proc};
use crate::{logf, machine_id, util};
use anyhow::{Result, anyhow};
use nix::sys::signal::Signal;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

pub const SESSION_CGROUP: &str = "/sys/fs/cgroup/memory/jarvis-session";
pub const RESCUE_CGROUP: &str = "/sys/fs/cgroup/memory/jarvis-rescue";
/// bytes kept outside the session's limit
const SESSION_RESERVE: i64 = 640 << 20;
/// the rescue cgroup's limit (of the reserve)
const RESCUE_MAX: i64 = 384 << 20;
/// where the unified hierarchy is mounted on an AWS (Flatcar) instance
const CGROUP_V2_ROOT: &str = "/sys/fs/cgroup";

/// the session cgroup's limit for a machine of total_kb (MemTotal), never under half the machine
pub fn session_limit(total_kb: i64) -> i64 {
    let total = total_kb << 10;
    (total - SESSION_RESERVE).max(total / 2)
}

/// the rescue cgroup's, never over a quarter of the machine
pub fn rescue_limit(total_kb: i64) -> i64 {
    RESCUE_MAX.min((total_kb << 10) / 4)
}

/// the keeper's, at boot (before the boot steps start)
pub fn make_cgroups() {
    if machine_id().is_empty() {
        return;
    }
    if let Err(e) = setup_cgroups() {
        logf!("memory limits: {e:#} (the session can fill the machine)");
    }
}

/// /sys/fs/cgroup is the unified hierarchy (CGROUP2_SUPER_MAGIC)
pub fn is_cgroup_v2(root: &str) -> bool {
    nix::sys::statfs::statfs(root).is_ok_and(|fs| fs.filesystem_type().0 == 0x63677270)
}

/// dir (a v1 memory cgroup path) where it is on this machine: on the unified hierarchy the same name at its root
pub fn cgroup_dir(dir: &str) -> PathBuf {
    if let Some(rel) = dir.strip_prefix(&format!("{CGROUP_V2_ROOT}/memory/"))
        && is_cgroup_v2(CGROUP_V2_ROOT)
    {
        return Path::new(CGROUP_V2_ROOT).join(rel);
    }
    PathBuf::from(dir)
}

/// the memory limit's file in a cgroup dir (as cgroup_dir gives it), v1 or v2
pub fn limit_file(dir: &Path) -> PathBuf {
    if dir.starts_with(format!("{CGROUP_V2_ROOT}/memory")) || !is_cgroup_v2(CGROUP_V2_ROOT) {
        return dir.join("memory.limit_in_bytes");
    }
    dir.join("memory.max")
}

fn setup_cgroups() -> Result<()> {
    let s = crate::memory::read_memory()?;
    if cgroup_dir(SESSION_CGROUP) != Path::new(SESSION_CGROUP) {
        // v2: the memory controller for the root's children first
        std::fs::write(
            Path::new(CGROUP_V2_ROOT).join("cgroup.subtree_control"),
            "+memory",
        )
        .map_err(|e| anyhow!("enabling the memory controller: {e}"))?;
    }
    for (dir, limit) in [
        (cgroup_dir(SESSION_CGROUP), session_limit(s.total_kb)),
        (cgroup_dir(RESCUE_CGROUP), rescue_limit(s.total_kb)),
    ] {
        std::fs::create_dir_all(&dir)?;
        std::fs::write(limit_file(&dir), limit.to_string())
            .map_err(|e| anyhow!("{}: {e}", dir.display()))?;
        logf!(
            "memory limit {} MB of {} MB for {}",
            limit >> 20,
            s.total_kb >> 10,
            dir.display()
        );
    }
    Ok(())
}

/// `unprotected`, as root before it drops: this process (and so everything it execs and starts) into the cgroup dir. No
/// cgroup (not a session machine, a failed setup) = nothing to join.
pub fn join_cgroup(dir: &str) {
    let dir = cgroup_dir(dir);
    let procs = dir.join("cgroup.procs");
    if !procs.exists() {
        return;
    }
    if let Err(e) = std::fs::write(&procs, std::process::id().to_string()) {
        logf!("memory limit: joining {}: {e}", dir.display());
    }
}

/// this process's pages stay in RAM (the keeper at boot, supervisor-core as it starts)
pub fn lock_memory(who: &str) {
    if machine_id().is_empty() {
        return;
    }
    match mlock_all() {
        Err(e) => logf!("{who}: locking its memory: {e:#}"),
        Ok(()) => logf!("{who}: memory locked in RAM"),
    }
}

fn mlock_all() -> Result<()> {
    use nix::sys::resource::{RLIM_INFINITY, Resource, setrlimit};
    setrlimit(Resource::RLIMIT_MEMLOCK, RLIM_INFINITY, RLIM_INFINITY)
        .map_err(|e| anyhow!("RLIMIT_MEMLOCK: {e}"))?;
    use nix::sys::mman::{MlockAllFlags, mlockall};
    mlockall(
        MlockAllFlags::MCL_CURRENT | MlockAllFlags::MCL_FUTURE | MlockAllFlags::from_bits_retain(4),
    )?;
    Ok(())
}

// ---- fabric userspace OOM backstop ----------------------------------------------------------------------------------
//
// Inside gVisor (fabric), /sys/fs/cgroup/memory/jarvis-session/memory.limit_in_bytes is synthetic and does not trigger
// guest OOM kills: when total sandbox memory hits the host memcg limit (7 GiB), the AWS host kernel OOM-kills the
// entire runsc sentry process at once. Aviary's own memguard reserves 12% (~860 MiB on 7 GiB) inside its inner PID
// namespace; this backstop runs in supervisor-core (outer PID namespace) at a tighter 8% / 512 MiB floor so it catches
// non-aviary sessions, outer-namespace processes, or bursts that get past the inner guard before the host kills the
// whole sandbox.

const FABRIC_MIN_RESERVE_KB: i64 = 512 * 1024;
const FABRIC_RESERVE_PCT: i64 = 8;
const FABRIC_MIN_VICTIM_KB: i64 = 32 * 1024;
const FABRIC_SAMPLE_MS: u64 = 500;
const FABRIC_SAMPLE_FAST_MS: u64 = 100;
const FABRIC_KILL_COOLDOWN_MS: u64 = 1500;

static FABRIC_OOM_KILLS: AtomicI64 = AtomicI64::new(0);

/// Cumulative processes killed by the fabric userspace OOM backstop (folded into MemSample.oom_kills).
pub fn fabric_oom_kills() -> i64 {
    FABRIC_OOM_KILLS.load(Ordering::Relaxed)
}

/// Headroom kept free below MemTotal on fabric (at least 512 MiB and at least 8% of total, capped at half of total).
pub fn fabric_oom_reserve_kb(total_kb: i64) -> i64 {
    let want = FABRIC_MIN_RESERVE_KB.max(total_kb.saturating_mul(FABRIC_RESERVE_PCT) / 100);
    want.min(total_kb / 2)
}

fn is_control_plane_comm(comm: &str) -> bool {
    matches!(
        comm,
        "jarvis-machine"
            | "supervisor-keep"
            | "supervisor"
            | "aviary-gateway"
            | "aviary-sandbox"
            | "jarvis-ssh"
            | "sshd"
            | "tmux"
            | "tmux: server"
            | "harness-aviary"
            | "harness-aviary."
    )
}

/// Pure victim choice: when avail_kb < reserve, pick the largest non-control-plane process >= 32 MiB RSS.
pub fn fabric_oom_victim(
    procs: &[Proc],
    total_kb: i64,
    avail_kb: i64,
    self_pid: i32,
    keeper_pid: i32,
) -> Option<Proc> {
    if total_kb <= 0 || avail_kb >= fabric_oom_reserve_kb(total_kb) {
        return None;
    }
    procs
        .iter()
        .filter(|p| {
            p.pid > 1
                && p.pid != self_pid
                && p.pid != keeper_pid
                && p.rss_kb >= FABRIC_MIN_VICTIM_KB
                && !is_control_plane_comm(&p.comm)
        })
        .max_by_key(|p| p.rss_kb)
        .cloned()
}

/// One fabric OOM guard check; returns the next sleep duration.
pub fn fabric_oom_step(self_pid: i32, keeper_pid: i32) -> Duration {
    let Ok(m) = read_memory() else {
        return Duration::from_millis(FABRIC_SAMPLE_MS);
    };
    let reserve = fabric_oom_reserve_kb(m.total_kb);
    if m.avail_kb < reserve {
        let procs = processes(|pid, _| pid > 1);
        if let Some(v) = fabric_oom_victim(&procs, m.total_kb, m.avail_kb, self_pid, keeper_pid)
            && signal_proc(v.pid, Signal::SIGKILL).is_ok()
        {
            FABRIC_OOM_KILLS.fetch_add(1, Ordering::Relaxed);
            logf!(
                "[oomguard] fabric backstop killed pid {} ({}, {} MB RSS) with {} MB free of {} MB",
                v.pid,
                v.comm,
                v.rss_kb / 1024,
                m.avail_kb / 1024,
                m.total_kb / 1024,
            );
            // If freeing this victim still leaves us inside the reserve, check again fast.
            if m.avail_kb.saturating_add(v.rss_kb) < reserve {
                return Duration::from_millis(FABRIC_SAMPLE_FAST_MS);
            }
            return Duration::from_millis(FABRIC_KILL_COOLDOWN_MS);
        }
    }
    let used = m.total_kb.saturating_sub(m.avail_kb);
    if used.saturating_mul(100) >= m.total_kb.saturating_mul(80) {
        Duration::from_millis(FABRIC_SAMPLE_FAST_MS)
    } else {
        Duration::from_millis(FABRIC_SAMPLE_MS)
    }
}

/// Long-running fabric OOM backstop started by supervisor-core on fabric machines.
pub fn fabric_oom_loop() {
    if machine_id().is_empty() {
        return;
    }
    let me = std::process::id() as i32;
    let kp = crate::supervisor::keeper_pid();
    logf!("fabric userspace OOM backstop on (pid {me}, keeper {kp})");
    loop {
        let wait = fabric_oom_step(me, kp);
        util::sleep(wait);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fabric_oom_protects_control_plane_and_picks_biggest_worker() {
        let seven_gib_kb = 7 * 1024 * 1024;
        assert_eq!(fabric_oom_reserve_kb(seven_gib_kb), 587_202); // ~573 MiB (8% of 7 GiB)
        let procs = vec![
            Proc {
                pid: 1,
                uid: 0,
                rss_kb: 500_000,
                comm: "jarvis-machine".into(),
            },
            Proc {
                pid: 10,
                uid: 0,
                rss_kb: 200_000,
                comm: "supervisor".into(),
            },
            Proc {
                pid: 11,
                uid: 0,
                rss_kb: 150_000,
                comm: "aviary-gateway".into(),
            },
            Proc {
                pid: 20,
                uid: 1000,
                rss_kb: 1_200_000,
                comm: "rustc".into(),
            },
            Proc {
                pid: 21,
                uid: 1000,
                rss_kb: 400_000,
                comm: "agy".into(),
            },
        ];
        // Healthy (1 GiB free): no victim.
        assert!(fabric_oom_victim(&procs, seven_gib_kb, 1024 * 1024, 2, 1).is_none());
        // Low (400 MiB free < ~573 MiB reserve): kills rustc, never control plane.
        let v = fabric_oom_victim(&procs, seven_gib_kb, 400 * 1024, 2, 1)
            .unwrap_or_else(|| panic!("expected victim"));
        assert_eq!((v.pid, v.comm.as_str()), (20, "rustc"));
    }
}
