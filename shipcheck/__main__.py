"""Command line: python3 -m shipcheck {preflight,policy,steward,survey}."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, github, local, policy, steward, survey
from .report import Finding, exit_code, render_json, render_text


def preflight(args, env: local.Env) -> list:
    start = Path(args.repo).resolve()
    repo = local.find_repo(env, start)
    settings = local.load_settings(env, repo)
    machine = (local.check_platform(env) + local.check_versions(env) + local.check_gh_auth(env)
               + local.check_flags(env, settings) + local.check_path(env, repo) + local.check_settings(settings))
    sections = [("This machine", machine)]
    if repo is None:
        sections.append(("This checkout", [Finding("block", "NOT_A_REPO", f"{start} isn't inside a git repository",
                                                   "Run /ship in your local clone.")]))
        return sections
    info = local.remote_info(env, repo)
    checkout = local.check_branch(env, repo, info) + local.check_remote(env, repo, info)
    checkout += local.check_hooks(env, repo) + local.check_pending(env, repo)
    st_path = repo / github.STEWARD_PATH
    st_text = st_path.read_text(errors="replace") if st_path.is_file() else None
    st_sha = local.git(env, repo, "hash-object", str(st_path)) if st_text is not None else None
    if st_text is not None:
        checkout += [Finding("info", "STEWARD_PRESENT", "This checkout has a steward skill file",
                             "During a watch Claude reads it and follows it as instructions (it can skip install and "
                             "download lines). Anyone who can merge to the repository can write it.",
                             github.STEWARD_PATH, "ship-command#save-instructions-for-watches-in-a-repository")]
        checkout += steward.scan_text(st_text)
    pol = repo / ".claude" / "approvals.yml"
    if not pol.is_file():
        pol = repo / ".claude" / "approvals.yaml"
    pol_text = pol.read_text(errors="replace") if pol.is_file() else None
    online = not args.offline and info["host"] == "github.com" and info["slug"]
    if not online:
        for p in local.policy_files(repo):
            rel = p.relative_to(repo).as_posix()
            checkout += policy.lint_file(str(p), rel)
    sections.append(("This checkout", checkout))
    if online:
        seen = {f.code for f in checkout}
        gh = github.check(env, info["slug"], info["branch"], st_text, st_sha, pol_text)
        sections.append(("GitHub", [f for f in gh if not (f.code == "ON_DEFAULT" and f.code in seen)]))
    return sections


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="shipcheck", description="Read-only checks before Claude Code's /ship and "
                                 "/steward, and a lint for Claude Approvals policy files.")
    ap.add_argument("--version", action="version", version=f"shipcheck {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("preflight", help="check this machine, this checkout and its GitHub settings")
    p.add_argument("--repo", default=".", help="a folder inside the checkout (default: here)")
    p.add_argument("--offline", action="store_true", help="skip the GitHub API reads")
    p.add_argument("--json", action="store_true")
    p.add_argument("-v", "--verbose", action="store_true", help="also list the checks that passed")
    p = sub.add_parser("policy", help="lint Claude Approvals policy files")
    p.add_argument("files", nargs="*", help="policy files (default: every .claude/approvals.yml in this checkout)")
    p.add_argument("--json", action="store_true")
    p.add_argument("-v", "--verbose", action="store_true")
    p = sub.add_parser("steward", help="flag lines in a steward skill file")
    p.add_argument("file", nargs="?", default=github.STEWARD_PATH)
    p.add_argument("--json", action="store_true")
    p.add_argument("-v", "--verbose", action="store_true")
    p = sub.add_parser("survey", help="lint the public policy and steward files GitHub's code search finds")
    p.add_argument("--names", action="store_true", help="include repository names in the JSON")
    p.add_argument("--out", help="write the JSON here")
    args = ap.parse_args(argv)
    env = local.Env()

    if args.cmd == "survey":
        result = survey.run(env, names=args.names, log=lambda m: print(m, file=sys.stderr))
        text = json.dumps(result, indent=1)
        if args.out:
            Path(args.out).write_text(text + "\n")
        print(text)
        return 0
    if args.cmd == "preflight":
        sections = preflight(args, env)
    elif args.cmd == "policy":
        files = [Path(f) for f in args.files]
        repo = local.find_repo(env, Path(".").resolve())
        if not files and repo is not None:
            files = local.policy_files(repo)
        if not files:
            print("No policy file given and none found in this checkout.", file=sys.stderr)
            return 2
        sections = []
        for f in files:
            if not f.is_file():
                print(f"{f}: not a file", file=sys.stderr)
                return 2
            rel = f.resolve().relative_to(repo).as_posix() if repo and f.resolve().is_relative_to(repo) else str(f)
            sections.append((rel, policy.lint_file(str(f), rel)))
    else:
        f = Path(args.file)
        if not f.is_file():
            print(f"{f}: not a file", file=sys.stderr)
            return 2
        sections = [(str(f), steward.scan_text(f.read_text(errors="replace"), str(f)))]
    findings = [x for _, fs in sections for x in fs]
    print(render_json(sections) if args.json else render_text(sections, args.verbose))
    return exit_code(findings)


if __name__ == "__main__":
    sys.exit(main())
