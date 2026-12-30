"""Select CI jobs. Only reuse complete jobs from a matching push tree on dev merges."""

import json
import os
from pathlib import Path
import subprocess

SPECIAL = ("core", "hy2", "dirtls", "adtp")
TESTS = (*SPECIAL, "crates")
RUST = {"format", "check", "windows", "android", "netns", "interop", *TESTS}
ALL = RUST | {"dashboard", "server-dashboard", "docs"}
NETNS = {"tun", "inbound", "ss", "lfp", "adtp", "tsubasa"}


def run(*args):
    return subprocess.check_output(args, text=True, timeout=30).strip()


def affected(paths, metadata):
    root = Path(metadata["workspace_root"])
    packages = metadata["packages"]
    owners = {Path(p["manifest_path"]).parent.relative_to(root).as_posix(): p["name"]
              for p in packages}
    changed = {owners[path] for path in paths}
    # Include optional, target-specific, build and test dependencies, even when renamed.
    while True:
        consumers = {p["name"] for p in packages
                     if any(d["name"] in changed for d in p["dependencies"])}
        if consumers <= changed:
            break
        changed |= consumers
    names = {name.removeprefix("calibox-") for name in changed}
    jobs = {"format", "check", "windows", "android"} | names.intersection(SPECIAL)
    if names.difference(SPECIAL):
        jobs.add("crates")
    if "core" in names:
        jobs.add("interop")
    if names & NETNS:
        jobs.add("netns")
    return jobs


def select(files):
    jobs, paths = set(), set()
    for file in files:
        if file.startswith("client-dashboard/"):
            jobs.add("dashboard")
        elif file.startswith("server-dashboard/"):
            jobs.add("server-dashboard")
        elif file.startswith("docs/"):
            jobs.add("docs")
            if file.startswith("docs/site/public/examples/"):
                jobs |= RUST
        elif file.startswith("crates/") and file.endswith(".rs"):
            paths.add("/".join(file.split("/")[:2]))
        elif file.startswith("src/") and file.endswith(".rs"):
            paths.add(".")
        elif "/" not in file and file.endswith(".md"):
            continue
        else:
            return ALL.copy()
    if paths:
        metadata = json.loads(run("cargo", "metadata", "--format-version", "1", "--locked", "--no-deps"))
        jobs |= affected(paths, metadata)
    return jobs


def passed(repo, sha):
    api = f"repos/{repo}/actions"
    runs = json.loads(run("gh", "api", f"{api}/workflows/ci.yml/runs?event=push&head_sha={sha}&per_page=1"))
    for push in runs["workflow_runs"]:
        if (push["conclusion"] == "success" and push["head_sha"] == sha
                and push["head_repository"]["full_name"] == repo):
            data = json.loads(run("gh", "api", f"{api}/runs/{push['id']}/jobs?per_page=100"))
            return {job["name"] for job in data["jobs"] if job["conclusion"] == "success"}
    return set()


def label(job):
    return f"test ({job})" if job in TESTS else job


def plan(event, ref, repo, before):
    if event == "workflow_dispatch" or ref == "refs/heads/main":
        return ALL.copy()
    if event != "push" or ref != "refs/heads/dev":
        # -z and --no-renames preserve both sides of moves across packages.
        files = subprocess.check_output(
            ["git", "diff", "--no-renames", "--name-only", "-z", "origin/dev...HEAD"]
        ).decode().split("\0")[:-1]
        return select(files)

    # Never skip integration checks for a different tree or a dependency update.
    parents = run("git", "show", "-s", "--format=%P", "HEAD").split()
    if len(parents) != 2 or parents[0] != before:
        return ALL.copy()
    if run("git", "rev-parse", "HEAD^{tree}") != run("git", "rev-parse", "HEAD^2^{tree}"):
        return ALL.copy()
    if run("git", "diff", "--name-only", before, "HEAD", "--", "Cargo.lock", "*Cargo.toml", ".cargo"):
        return ALL.copy()
    successes = passed(repo, parents[1])
    print("Reusing:", sorted(successes))
    return {job for job in ALL if label(job) not in successes}


def matrix(jobs):
    for name in TESTS:
        if name not in jobs:
            continue
        packages = f"-p calibox-{name}"
        if name == "core":
            packages += " --features tsubasa"
        if name == "crates":
            packages = "--workspace" + "".join(f" --exclude calibox-{p}" for p in SPECIAL)
        yield dict(name=name, packages=packages, serial=name == "adtp")


if __name__ == "__main__":
    env = os.environ
    try:
        jobs = set() if env.get("REPEAT") else plan(
            env["GITHUB_EVENT_NAME"], env["GITHUB_REF"], env["GITHUB_REPOSITORY"], env.get("BEFORE"))
    except (subprocess.SubprocessError, OSError, ValueError, KeyError, TypeError) as error:
        print(f"::warning::CI selection failed ({type(error).__name__}), running all jobs")
        jobs = ALL.copy()
    tests = list(matrix(jobs))
    print("Selected:", sorted(jobs))
    with open(env["GITHUB_OUTPUT"], "a") as output:
        print("jobs=" + json.dumps(sorted(jobs)), file=output)
        print("tests=" + json.dumps(tests), file=output)
