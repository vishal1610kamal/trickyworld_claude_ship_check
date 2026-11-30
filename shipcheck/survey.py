"""Survey public repositories: Claude Approvals policy files and steward skill files that GitHub's code search
finds, linted with this tool. Read-only: code search, file contents and branch rules, through `gh api`.

GitHub's code search API covers default branches of the repositories it has indexed, so the counts are a
sample, not a census. The summary holds counts only; --names adds repository names to the JSON for your own
follow-up.
"""
from __future__ import annotations

import base64
import collections
import json
import time
import urllib.parse

from . import policy, steward, yamlmini
from .github import APPROVALS_CHECK, CLAUDE_APP_ID, api, required_checks
from .local import Env

APPROVAL_QUERIES = ["filename:approvals.yml path:.claude", "filename:approvals.yaml path:.claude",
                    '"claude/code_review" filename:approvals.yml']
STEWARD_QUERY = "path:.claude/skills/steward filename:SKILL.md"
SEARCH_PAUSE = 7.0   # code search allows 10 requests a minute


def search(env: Env, q: str, pause: float, max_pages: int = 10) -> list[dict]:
    items, page = [], 1
    while page <= max_pages:
        code, so, se = env.run(["gh", "api", "-X", "GET", "search/code", "-f", f"q={q}", "-f", "per_page=100",
                                "-f", f"page={page}"], timeout=60)
        time.sleep(pause)
        if code != 0:
            raise RuntimeError(f"code search failed: {(se or so).strip()[:200]}")
        data = json.loads(so)
        batch = data.get("items") or []
        items += batch
        if len(batch) < 100 or len(items) >= min(data.get("total_count", 0), 1000):
            break
        page += 1
    return items


def fetch(env: Env, item: dict) -> str | None:
    data, _ = api(env, item["url"].replace("https://api.github.com/", ""))
    if not isinstance(data, dict) or "content" not in data:
        return None
    return base64.b64decode(data["content"]).decode("utf-8", "replace")


def classify(path: str, text: str) -> str:
    if not (path.endswith(".claude/approvals.yml") or path.endswith(".claude/approvals.yaml")):
        return "not-a-policy-path"
    try:
        doc = yamlmini.load(text)
    except yamlmini.YAMLError:
        return "broken-yaml"
    if not isinstance(doc, dict) or doc.get("version") != 1 or not isinstance(doc.get("rules"), list):
        return "not-version-1"
    return "root" if path in (".claude/approvals.yml", ".claude/approvals.yaml") else "directory"


def run(env: Env, names: bool = False, pause: float = SEARCH_PAUSE, log=print) -> dict:
    found: dict[tuple, dict] = {}
    for q in APPROVAL_QUERIES:
        for it in search(env, q, pause):
            found[(it["repository"]["full_name"], it["path"])] = it
    log(f"approvals files found: {len(found)}")
    kinds = collections.Counter()
    codes = collections.Counter()
    modes = collections.Counter()
    per_repo = {}
    root_repos = {}
    for (repo, path), it in sorted(found.items()):
        text = fetch(env, it)
        if text is None:
            kinds["unreadable"] += 1
            continue
        kind = classify(path, text)
        kinds[kind] += 1
        if kind == "not-version-1" or kind == "broken-yaml":
            codes["POLICY_REFUSED (not a version 1 policy)"] += 1
        if kind != "root":
            continue
        fs = policy.lint_text(text, path, root=True)
        cs = sorted({f.code for f in fs})
        observe = "OBSERVE" in cs
        modes["observe" if observe else "enforce"] += 1
        for c in cs:
            codes[c] += 1
        root_repos[repo] = {"observe": observe, "codes": cs, "default_branch": it["repository"].get("default_branch")}
        per_repo[f"{repo}:{path}"] = cs

    required = collections.Counter()
    for repo, info in sorted(root_repos.items()):
        meta, _ = api(env, f"repos/{repo}")
        if not isinstance(meta, dict):   # one retry: GitHub's API fails now and then
            time.sleep(min(pause, 2.0))
            meta, _ = api(env, f"repos/{repo}")
        branch = (meta or {}).get("default_branch") if isinstance(meta, dict) else None
        if not branch:
            required["unreadable"] += 1
            continue
        rules, _ = api(env, f"repos/{repo}/rules/branches/{urllib.parse.quote(branch, safe='')}")
        bdata, _ = api(env, f"repos/{repo}/branches/{urllib.parse.quote(branch, safe='')}")
        checks = required_checks(rules if isinstance(rules, list) else [], bdata if isinstance(bdata, dict) else {})
        ca = [c for c in checks if c["context"] == APPROVALS_CHECK]
        key = ("observe" if info["observe"] else "enforce") + ": " + (
            "required, Claude app source" if any(c["app_id"] == CLAUDE_APP_ID for c in ca)
            else "required, other or any source" if ca else "not required")
        required[key] += 1
        info["required"] = key

    st_items = search(env, STEWARD_QUERY, pause)
    st = collections.Counter()
    st_total = 0
    for it in st_items:
        if it["path"] != ".claude/skills/steward/SKILL.md":
            continue
        text = fetch(env, it)
        if text is None:
            continue
        st_total += 1
        for code, hit in steward.summary(text).items():
            st[code] += int(hit)
    result = {
        "date": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
        "approvals_files": dict(kinds),
        "root_policies": sum(1 for _ in root_repos),
        "root_policy_modes": dict(modes),
        "root_policy_findings": dict(sorted(codes.items(), key=lambda x: -x[1])),
        "claude_approvals_check_on_default_branch": dict(required),
        "steward_files": st_total,
        "steward_lines": dict(st),
        "note": "GitHub code search covers indexed default branches only: a sample, not a census.",
    }
    if names:
        result["per_repo"] = {r: i for r, i in root_repos.items()}
        result["per_file"] = per_repo
    return result
