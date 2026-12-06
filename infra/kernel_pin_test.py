#!/usr/bin/env python3
"""infra/kernel-pin.py on a made-up history over this checkout's rust/kernel and the crates it builds against: tests,
test-only modules, inline test modules, comments and Dockerfile comments move nothing; a spawner edit moves only the
other copy's spawner, and only after a Kernel-Release trailer; an edit after the release needs another; a shared
crate, Cargo.lock and a deleted module count; the serving copy never moves; apply gives the other copy the release's
build and the serving copy's images, replicas 1 and the hold, which refuses the next release until kernel-flipped.
Offline; needs git: python3 infra/kernel_pin_test.py"""
import importlib.util, os, re, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PIN = os.path.join(ROOT, "infra", "kernel-pin.py")
spec = importlib.util.spec_from_file_location("kernel_pin", PIN)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
d = tempfile.mkdtemp()
env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
git = lambda *a: subprocess.run(["git", *a], cwd=d, env=env, check=True, capture_output=True, text=True).stdout.strip()

TREE = ["rust/Cargo.toml", "rust/Cargo.lock", "rust/rust-toolchain.toml", "rust/kernel", "rust/sig", "rust/doc", "rust/go",
        "rust/nethttp"]
arch = subprocess.run(["git", "archive", "HEAD", *TREE], cwd=ROOT, check=True, capture_output=True).stdout
if not os.path.exists(os.path.join(ROOT, "rust/kernel/Dockerfile")):
    sys.exit("rust/kernel/Dockerfile is missing")
subprocess.run(["tar", "-x", "-C", d], input=arch, check=True)
# the working tree's Dockerfile (this test may run before it is committed)
open(os.path.join(d, "rust/kernel/Dockerfile"), "w").write(open(os.path.join(ROOT, "rust/kernel/Dockerfile")).read())
git("init", "-q", "-b", "main")
git("add", "-A")
git("commit", "-qm", "base")
yaml_src = open(os.path.join(ROOT, "k8s", "cluster", "kernel", "kernel.yaml")).read()
# the steps below start from blue serving, green idle and no release in flight, whatever the live file holds now (a
# release waiting for Deyao's signature leaves the hold on one copy)
yaml_src = yaml_src.replace(f", annotations: {{ {M.HOLD} }}", "")
yaml_src = "\n---\n".join(re.sub(r"(?m)^  replicas: \d+$", "  replicas: " + ("1" if "color: blue" in part else "0"), part)
                            if "kind: Deployment" in part else part for part in yaml_src.split("\n---\n"))
KF = os.path.join(d, "kernel.yaml")


def pin_all(c):
    s = re.sub(r"ghcr.io/de0ch/jarvis4-kernel:(latest|sha-[0-9a-f]{12}(@sha256:[0-9a-f]{64})?)",
               "ghcr.io/de0ch/jarvis4-kernel:sha-" + c[:12], yaml_src)
    open(KF, "w").write(s)


def edit(path, add, msg):
    with open(os.path.join(d, path), "a") as f:
        f.write(add)
    git("add", "-A")
    git("commit", "-qm", msg)
    return git("rev-parse", "HEAD")


def replace(path, a, b, msg):
    p = os.path.join(d, path)
    s = open(p).read()
    assert a in s, (path, a)
    open(p, "w").write(s.replace(a, b, 1))
    git("add", "-A")
    git("commit", "-qm", msg)
    return git("rev-parse", "HEAD")


def plan(sha):
    r = subprocess.run([sys.executable, PIN, "plan", KF, "blue", sha], cwd=d, capture_output=True, text=True)
    return r.returncode, r.stdout.split(), r.stderr


base = git("rev-parse", "HEAD")
pin_all(base)

# 1. tests, test-only modules (kt, kerneltest), an inline test module, full-line comments and a Dockerfile comment
# are not inputs
edit("rust/kernel/src/spawner/tests.rs", "\n// x\nfn _x() {}\n", "test")
edit("rust/kernel/src/kerneltest.rs", "\nfn _x() {}\n", "kerneltest")
edit("rust/kernel/src/kt.rs", "\nfn _x() {}\n", "kt")
edit("rust/kernel/tests/flow.rs", "\nfn _x() {}\n", "an integration test")
replace("rust/kernel/src/spawner/aws.rs", "#[cfg(test)]\nmod tests {\n", "#[cfg(test)]\nmod tests {\n    fn _x() {}\n", "aws's test module")
edit("rust/kernel/src/spawner/aws.rs", "\n// a comment\n", "a comment")
edit("rust/sig/src/lib.rs", "\n/// a doc comment\n", "a comment in sig")
c = edit("rust/kernel/Dockerfile", "\n# a comment\n", "dockerfile comment")
assert plan(c) == (0, [], ""), plan(c)

# 2. a spawner source edit without a release: refused, names the file, moves nothing
c = edit("rust/kernel/src/spawner/aws.rs", "\nfn _y() {}\n", "spawner change")
rc, out, err = plan(c)
assert rc == 1 and out == [] and "rust/kernel/src/spawner/aws.rs" in err and "spawner-blue (spawner" in err and "notary" not in err, (rc, out, err)

# 3. a malformed trailer doesn't count; Deyao's trailer moves the spawner alone
git("commit", "-q", "--allow-empty", "-m", "release\n\nKernel-Release: placement retries")
rc, out, err = plan(git("rev-parse", "HEAD"))
assert rc == 1 and "malformed" in err, (rc, err)
git("commit", "-q", "--allow-empty", "-m", "release\n\nKernel-Release: placement retries (Deyao, 2026-10-24)")
rel = git("rev-parse", "HEAD")
rc, out, err = plan(rel)
assert (rc, out) == (0, ["spawner-green"]), (rc, out, err)

# 4. an edit after the release needs another one; a sig edit touches every component, each moving only in green
c = edit("rust/sig/src/lib.rs", "\nfn _y() {}\n", "sig change")
rc, out, err = plan(c)
assert rc == 1 and out == [] and "secrets-blue (secrets" in err, (rc, out, err)
git("commit", "-q", "--allow-empty", "-m", "release 2\n\nKernel-Release: sig fix (Deyao, 2026-10-24)")
rc, out, err = plan(git("rev-parse", "HEAD"))
assert rc == 0 and not [o for o in out if o.endswith("-blue")] and {"spawner-green", "notary-green", "secrets-green"} <= set(out), (rc, out, err)

# 5. a deleted module counts for the components that reach it; the kernel's Cargo.lock packages count, others don't
pin_all(git("rev-parse", "HEAD"))
os.remove(os.path.join(d, "rust/kernel/src/notary.rs"))
git("add", "-A")
git("commit", "-qm", "delete")
rc, out, err = plan(git("rev-parse", "HEAD"))
assert rc == 1 and "rust/kernel/src/notary.rs" in err and "notary-blue (notary" in err and "mover-blue" not in err, (rc, err)
pin_all(git("rev-parse", "HEAD"))
lock = open(os.path.join(d, "rust/Cargo.lock")).read()
other = re.search(r'\[\[package\]\]\nname = "e2e-kernel"\nversion = "([^"]+)"', lock)
c = replace("rust/Cargo.lock", f'name = "e2e-kernel"\nversion = "{other.group(1)}"', 'name = "e2e-kernel"\nversion = "9.9.9"', "another crate's version")
assert plan(c) == (0, [], ""), plan(c)
m = re.search(r'name = "serde_json"\nversion = "([^"]+)"', lock)
c = replace("rust/Cargo.lock", f'name = "serde_json"\nversion = "{m.group(1)}"', 'name = "serde_json"\nversion = "9.9.9"', "serde_json")
rc, out, err = plan(c)
assert rc == 1 and "rust/Cargo.lock (the kernel's dependencies)" in err and "gullible-blue (gullible" in err, (rc, err)

# 6. apply: the named green Deployment onto the build, every other green one onto blue's image, all of green replicas 1
# and held; blue untouched
pin_all(base)
ds = lambda: {n: (r, cp, pin, i) for n, r, cp, pin, i in M.deployments(open(KF).read())}
parts = lambda: open(KF).read().split("\n---\n")
blue_before = [parts()[i] for n, (_, cp, _, i) in ds().items() if cp == "blue"]
subprocess.run([sys.executable, PIN, "apply", KF, "blue", "ghcr.io/de0ch/jarvis4-kernel:sha-bbbbbbbbbbbb@sha256:" + "2" * 64, "spawner-green"], check=True)
for n, (_, cp, pin, i) in ds().items():
    p = parts()[i]
    if cp == "green":
        assert ("replicas: 1" in p and M.HOLD in p and pin == ("bbbbbbbbbbbb" if n == "spawner-green" else base[:12])), (n, p)
assert [parts()[i] for n, (_, cp, _, i) in ds().items() if cp == "blue"] == blue_before

# 7. the hold refuses the next release (green may serve already); nothing to move passes
git("commit", "-q", "--allow-empty", "-m", "release 3\n\nKernel-Release: more (Deyao, 2026-10-24)")
rc, out, err = plan(git("rev-parse", "HEAD"))
assert rc == 1 and out == [] and "in flight on the green copy" in err, (rc, out, err)
# ...but a build that changes nothing the held copy was built from passes with nothing to move (the release in flight
# already has it): only an input change past the held build waits on the flip
held_src = open(KF).read()
prev = git("rev-parse", "HEAD~1")
open(KF, "w").write("\n---\n".join(re.sub(r"ghcr.io/de0ch/jarvis4-kernel:sha-[0-9a-f]{12}(@sha256:[0-9a-f]{64})?",
                                           "ghcr.io/de0ch/jarvis4-kernel:sha-" + prev[:12], part) if "color: green" in part else part
                                    for part in held_src.split("\n---\n")))
rc, out, err = plan(git("rev-parse", "HEAD"))
assert rc == 0 and out == [], (rc, out, err)
open(KF, "w").write(held_src)

# 8. flipped: green's holds go, blue goes to replicas 0; with green serving, the next release lands on blue
subprocess.run([sys.executable, PIN, "flipped", KF, "green"], check=True)
for n, (_, cp, _, i) in ds().items():
    p = parts()[i]
    assert M.HOLD not in p and ("replicas: 0" in p) == (cp == "blue"), (n, p)
r = subprocess.run([sys.executable, PIN, "plan", KF, "green", git("rev-parse", "HEAD")], cwd=d, capture_output=True, text=True)
assert r.returncode == 0 and r.stdout.split() and all(o.endswith("-blue") for o in r.stdout.split()), (r.returncode, r.stdout, r.stderr)

# 9. the bootstrap (the first rollout): blue serves unpinned (:latest), green idle; a release pins blue itself onto the
# build in place, no hold, green untouched (replicas 0, :latest); without the trailer nothing moves
# (the live file's copies are set to that state first: which copy serves in git right now doesn't matter here)
boot_src = re.sub(r"ghcr.io/de0ch/jarvis4-kernel:(latest|sha-[0-9a-f]{12}(@sha256:[0-9a-f]{64})?)", "ghcr.io/de0ch/jarvis4-kernel:latest", yaml_src)
boot_src = "\n---\n".join(re.sub(r"(?m)^  replicas: \d+$", "  replicas: " + ("1" if "color: blue" in part else "0"), part)
                            if "kind: Deployment" in part else part for part in boot_src.split("\n---\n"))
open(KF, "w").write(boot_src)
d2 = tempfile.mkdtemp()
git2 = lambda *a: subprocess.run(["git", *a], cwd=d2, env=env, check=True, capture_output=True, text=True).stdout.strip()
subprocess.run(["tar", "-x", "-C", d2], input=arch, check=True)
open(os.path.join(d2, "rust/kernel/Dockerfile"), "w").write(open(os.path.join(ROOT, "rust/kernel/Dockerfile")).read())
git2("init", "-q", "-b", "main"); git2("add", "-A"); git2("commit", "-qm", "two copies")
r = subprocess.run([sys.executable, PIN, "plan", KF, "blue", git2("rev-parse", "HEAD")], cwd=d2, capture_output=True, text=True)
assert r.returncode == 1 and r.stdout.split() == [] and "notary-blue (notary, pinned latest)" in r.stderr, (r.returncode, r.stdout, r.stderr)
git2("commit", "-q", "--allow-empty", "-m", "first release\n\nKernel-Release: two copies (Deyao, 2026-10-24)")
r = subprocess.run([sys.executable, PIN, "plan", KF, "blue", git2("rev-parse", "HEAD")], cwd=d2, capture_output=True, text=True)
moved = r.stdout.split()
assert r.returncode == 0 and sorted(moved) == sorted(n for n, (_, cp, _, _) in ds().items() if cp == "blue"), (r.returncode, moved, r.stderr)
subprocess.run([sys.executable, PIN, "apply", KF, "blue", "ghcr.io/de0ch/jarvis4-kernel:sha-cccccccccccc@sha256:" + "3" * 64, *moved], check=True)
for n, (_, cp, pin, i) in ds().items():
    p = parts()[i]
    assert M.HOLD not in p, (n, p)
    if cp == "blue":
        assert pin == "cccccccccccc" and "replicas: 1" in p, (n, p)
    else:
        assert pin is None and "replicas: 0" in p, (n, p)

# 10. declarative desired.yaml: changing a Deployment's pod template in desired.yaml (with no Rust code change)
# requires a Kernel-Release trailer and stages the new template on the standby copy while keeping the serving copy's
# image and leaving the serving copy byte-for-byte untouched
d3 = tempfile.mkdtemp()
git3 = lambda *a: subprocess.run(["git", *a], cwd=d3, env=env, check=True, capture_output=True, text=True).stdout.strip()
subprocess.run(["tar", "-x", "-C", d3], input=arch, check=True)
open(os.path.join(d3, "rust/kernel/Dockerfile"), "w").write(open(os.path.join(ROOT, "rust/kernel/Dockerfile")).read())
os.makedirs(os.path.join(d3, "k8s/cluster/kernel"), exist_ok=True)
K3 = os.path.join(d3, "k8s/cluster/kernel/kernel.yaml")
D3 = os.path.join(d3, "k8s/cluster/kernel/desired.yaml")
A3 = os.path.join(d3, "k8s/cluster/kernel/active-kernel.txt")
open(D3, "w").write(open(os.path.join(ROOT, "k8s/cluster/kernel/desired.yaml")).read())
open(A3, "w").write("blue\n")
open(K3, "w").write(yaml_src)
git3("init", "-q", "-b", "main")
git3("add", "-A")
git3("commit", "-qm", "base")
base3 = git3("rev-parse", "HEAD")
k3_pinned = re.sub(r"ghcr.io/de0ch/jarvis4-kernel:(latest|sha-[0-9a-f]{12}(@sha256:[0-9a-f]{64})?)",
                   "ghcr.io/de0ch/jarvis4-kernel:sha-" + base3[:12], yaml_src)
open(K3, "w").write(k3_pinned)
git3("add", "-A")
git3("commit", "-qm", "pin base")
pinned3 = git3("rev-parse", "HEAD")

# check passes on clean state
r = subprocess.run([sys.executable, PIN, "check", "k8s/cluster/kernel/kernel.yaml", "k8s/cluster/kernel/active-kernel.txt", pinned3], cwd=d3, capture_output=True, text=True)
assert r.returncode == 0, (r.returncode, r.stderr)

# edit spawner's pod label in desired.yaml without a Kernel-Release trailer → refused
ds_txt = open(D3).read()
assert 'egress: "spawner"' in ds_txt
open(D3, "w").write(ds_txt.replace('egress: "spawner"', 'egress: "custom"', 1))
git3("add", "-A")
git3("commit", "-qm", "change spawner label in desired.yaml")
r = subprocess.run([sys.executable, PIN, "plan", "k8s/cluster/kernel/kernel.yaml", "blue", git3("rev-parse", "HEAD")], cwd=d3, capture_output=True, text=True)
assert r.returncode == 1 and "desired.yaml (Deployment spec)" in r.stderr and "spawner-blue" in r.stderr, (r.returncode, r.stdout, r.stderr)

# add Kernel-Release trailer → stages spawner-green=keep (new template, serving's image)
git3("commit", "-q", "--allow-empty", "-m", "release spec\n\nKernel-Release: custom spawner label (Deyao, 2026-12-06)")
r = subprocess.run([sys.executable, PIN, "plan", "k8s/cluster/kernel/kernel.yaml", "blue", git3("rev-parse", "HEAD")], cwd=d3, capture_output=True, text=True)
assert r.returncode == 0 and r.stdout.split() == ["spawner-green=keep"], (r.returncode, r.stdout, r.stderr)

# apply stages spawner-green with new label + blue's image + hold, leaving blue byte-for-byte untouched
blue_before3 = [p for p in open(K3).read().split("\n---\n") if "kind: Deployment" in p and "color: blue" in p]
subprocess.run([sys.executable, PIN, "apply", "k8s/cluster/kernel/kernel.yaml", "blue",
                "ghcr.io/de0ch/jarvis4-kernel:sha-dddddddddddd@sha256:" + "4" * 64, "spawner-green=keep"], cwd=d3, check=True)
parts3 = open(K3).read().split("\n---\n")
blue_after3 = [p for p in parts3 if "kind: Deployment" in p and "color: blue" in p]
assert blue_after3 == blue_before3, "apply mutated serving copy!"
sp_green = next(p for p in parts3 if "name: spawner-green," in p)
assert 'egress: "custom"' in sp_green and f"sha-{base3[:12]}" in sp_green and M.HOLD in sp_green and "replicas: 1" in sp_green, sp_green

# check passes after apply (serving copy untouched)
r = subprocess.run([sys.executable, PIN, "check", "k8s/cluster/kernel/kernel.yaml", "k8s/cluster/kernel/active-kernel.txt", pinned3], cwd=d3, capture_output=True, text=True)
assert r.returncode == 0, (r.returncode, r.stderr)

# 11. check catches direct edits to the serving copy's pod template in kernel.yaml, and sync-static reconciles non-Deployment drift
k3_saved = open(K3).read()
open(K3, "w").write(k3_saved.replace('egress: "spawner"', 'egress: "broken"', 1))
r = subprocess.run([sys.executable, PIN, "check", "k8s/cluster/kernel/kernel.yaml", "k8s/cluster/kernel/active-kernel.txt", pinned3], cwd=d3, capture_output=True, text=True)
assert r.returncode == 1 and "belongs to the serving kernel copy (blue)" in r.stderr, (r.returncode, r.stderr)

# restore kernel.yaml, edit a NetworkPolicy in desired.yaml → check flags non-Deployment drift → sync-static fixes it without touching Deployments
open(K3, "w").write(k3_saved)
d3_saved = open(D3).read()
open(D3, "w").write(d3_saved.replace("port: 22, protocol: TCP", "port: 2222, protocol: TCP", 1))
r = subprocess.run([sys.executable, PIN, "check", "k8s/cluster/kernel/kernel.yaml", "k8s/cluster/kernel/active-kernel.txt", pinned3], cwd=d3, capture_output=True, text=True)
assert r.returncode == 1 and "non-Deployment resources differ" in r.stderr, (r.returncode, r.stderr)
subprocess.run([sys.executable, PIN, "sync-static", "k8s/cluster/kernel/kernel.yaml"], cwd=d3, check=True)
r = subprocess.run([sys.executable, PIN, "check", "k8s/cluster/kernel/kernel.yaml", "k8s/cluster/kernel/active-kernel.txt", pinned3], cwd=d3, capture_output=True, text=True)
assert r.returncode == 0, (r.returncode, r.stderr)
assert [p for p in open(K3).read().split("\n---\n") if "kind: Deployment" in p and "color: blue" in p] == blue_before3

print("ok: kernel_pin_test")
