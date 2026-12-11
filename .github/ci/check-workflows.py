#!/usr/bin/env python3
"""Validate GitHub Actions reusable-workflow (`workflow_call`) permission inheritance.

GitHub Actions fails a workflow with `startup_failure` when a caller job invokes a local
reusable workflow (`uses: ./.github/workflows/<callee>.yml`) without granting every
permission requested by the callee (at callee top-level or any callee job) at equal or
higher scope (`write` >= `read` > `none`). `actionlint` does not enforce this rule, so
`branch.yml` runs this zero-dependency check alongside `actionlint`.
"""

from __future__ import annotations

import pathlib
import re
import sys

LEVEL = {"none": 0, "read": 1, "write": 2}


def strip_comment(line: str) -> str:
    in_sq = False
    in_dq = False
    for i, ch in enumerate(line):
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "#" and not in_sq and not in_dq and (i == 0 or line[i - 1].isspace()):
            return line[:i]
    return line


def parse_flow_map(text: str) -> dict[str, int]:
    inner = text.strip()
    assert inner.startswith("{") and inner.endswith("}"), f"bad flow map: {text!r}"
    inner = inner[1:-1].strip()
    if not inner:
        return {}
    out: dict[str, int] = {}
    for pair in inner.split(","):
        pair = pair.strip()
        if not pair:
            continue
        k, sep, v = pair.partition(":")
        if not sep:
            raise ValueError(f"bad permissions entry: {pair!r}")
        key = k.strip().strip("'\"")
        val = v.strip().strip("'\"")
        lvl = LEVEL.get(val, -1)
        if lvl < 0:
            raise ValueError(f"unknown permission level {val!r} for scope {key!r}")
        out[key] = lvl
    return out


def parse_workflow(text: str) -> tuple[tuple[str, dict[str, int]], dict[str, dict]]:
    """Extract workflow-level permissions and per-job {uses, permissions} using zero-dep YAML scanning."""
    lines = text.splitlines()
    wf_perms: tuple[str, dict[str, int]] = ("unspecified", {})
    jobs: dict[str, dict] = {}

    i = 0
    n = len(lines)

    def read_perms_block(header_val: str, base_indent: int, start_idx: int) -> tuple[tuple[str, dict[str, int]], int]:
        val = header_val.strip().strip("'\"")
        if val == "write-all":
            return (("write-all", {}), start_idx)
        if val == "read-all":
            return (("read-all", {}), start_idx)
        if header_val.strip().startswith("{"):
            return (("map", parse_flow_map(header_val)), start_idx)
        if val:
            raise ValueError(f"unexpected permissions value: {header_val!r}")
        scopes: dict[str, int] = {}
        j = start_idx
        while j < n:
            raw = strip_comment(lines[j]).rstrip()
            if not raw.strip():
                j += 1
                continue
            ind = len(raw) - len(raw.lstrip(" "))
            if ind <= base_indent:
                break
            m = re.match(r"^\s*([a-z0-9-]+)\s*:\s*([^\s]+)\s*$", raw)
            if not m:
                raise ValueError(f"bad permission line: {raw!r}")
            lvl = LEVEL.get(m.group(2).strip("'\""), -1)
            if lvl < 0:
                raise ValueError(f"unknown permission level {m.group(2)!r} for scope {m.group(1)!r}")
            scopes[m.group(1)] = lvl
            j += 1
        return (("map", scopes), j)

    in_jobs = False
    jobs_indent = -1
    cur_job: str | None = None
    cur_job_indent = -1
    in_steps = False
    steps_indent = -1

    while i < n:
        raw = strip_comment(lines[i]).rstrip()
        if not raw.strip():
            i += 1
            continue
        ind = len(raw) - len(raw.lstrip(" "))
        stripped = raw.strip()

        if ind == 0:
            in_jobs = False
            cur_job = None
            in_steps = False
            if stripped.startswith("permissions:"):
                wf_perms, i = read_perms_block(stripped[len("permissions:") :], 0, i + 1)
                continue
            if stripped == "jobs:":
                in_jobs = True
                jobs_indent = 0
            i += 1
            continue

        if in_jobs:
            if cur_job is not None and ind <= cur_job_indent:
                cur_job = None
                in_steps = False
            if in_steps and ind <= steps_indent:
                in_steps = False
            if cur_job is None and ind > jobs_indent:
                m = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*$", stripped)
                if m:
                    cur_job = m.group(1)
                    cur_job_indent = ind
                    jobs[cur_job] = {"uses": None, "permissions": None}
                    i += 1
                    continue
            elif cur_job is not None and not in_steps:
                if stripped.startswith("steps:"):
                    in_steps = True
                    steps_indent = ind
                elif stripped.startswith("uses:"):
                    jobs[cur_job]["uses"] = stripped[len("uses:") :].strip().strip("'\"")
                elif stripped.startswith("permissions:"):
                    perms, i = read_perms_block(stripped[len("permissions:") :], ind, i + 1)
                    jobs[cur_job]["permissions"] = perms
                    continue
        i += 1

    return wf_perms, jobs


def required_by_callee(wf_perms: tuple[str, dict[str, int]], jobs: dict[str, dict]) -> dict[str, int]:
    req: dict[str, int] = {}

    def merge(perms: tuple[str, dict[str, int]] | None) -> None:
        if not perms:
            return
        mode, scopes = perms
        if mode == "map":
            for k, lvl in scopes.items():
                if lvl > req.get(k, 0):
                    req[k] = lvl

    merge(wf_perms)
    for job in jobs.values():
        merge(job.get("permissions"))
    return req


def level_name(lvl: int) -> str:
    for name, val in LEVEL.items():
        if val == lvl:
            return name
    return str(lvl)


def check_workflows(workflows_dir: pathlib.Path) -> list[str]:
    parsed: dict[str, tuple[tuple[str, dict[str, int]], dict[str, dict]]] = {}
    errors: list[str] = []
    for path in sorted(workflows_dir.glob("*.yml")):
        try:
            parsed[path.name] = parse_workflow(path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{path.name}: parse error: {exc}")

    for caller_name, (wf_perms, jobs) in parsed.items():
        for job_id, job in jobs.items():
            uses = job.get("uses")
            if not isinstance(uses, str) or not uses.startswith("./.github/workflows/"):
                continue
            callee_file = uses.removeprefix("./.github/workflows/").split("@", 1)[0]
            callee = parsed.get(callee_file)
            if callee is None:
                errors.append(f"{caller_name} job {job_id}: calls missing workflow {uses}")
                continue
            needed = required_by_callee(*callee)
            if not needed:
                continue
            mode, granted = job["permissions"] if job["permissions"] is not None else wf_perms
            if mode == "write-all":
                continue
            if mode == "unspecified":
                if needed.get("id-token", 0) > 0:
                    errors.append(
                        f"{caller_name} job {job_id} -> {callee_file}: missing explicit permission "
                        f"id-token: {level_name(needed['id-token'])}"
                    )
                continue
            for scope, req_lvl in sorted(needed.items()):
                got_lvl = 1 if mode == "read-all" else granted.get(scope, 0)
                if got_lvl < req_lvl:
                    errors.append(
                        f"{caller_name} job {job_id} -> {callee_file}: requires "
                        f"{scope}: {level_name(req_lvl)}, caller grants {level_name(got_lvl)}"
                    )
    return errors


def main(argv: list[str]) -> int:
    target = pathlib.Path(argv[1]) if len(argv) > 1 else pathlib.Path(".github/workflows")
    errors = check_workflows(target)
    if errors:
        for e in errors:
            print(f"::error::{e}", file=sys.stderr)
        return 1
    print(f"check-workflows: ok ({len(list(target.glob('*.yml')))} workflows)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
