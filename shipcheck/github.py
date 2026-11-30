"""Read-only GitHub checks through the GitHub CLI (`gh api`, GET requests only).

Sources: code.claude.com/docs/en/ship-command, approvals-setup, approvals-github-rules (30 November 2026) and
GitHub's REST API for pull requests, branches and rulesets.
"""
from __future__ import annotations

import base64
import json
import urllib.parse

from . import policy, steward
from .local import Env
from .report import Finding

CLAUDE_APP_ID = 1236702          # the Claude GitHub App, the source GitHub should accept for "Claude Approvals"
APPROVALS_CHECK = "Claude Approvals"
STEWARD_LABEL = "claude-pr-steward-watching"
STEWARD_PATH = ".claude/skills/steward/SKILL.md"


def api(env: Env, path: str, paginate: bool = False):
    """GET a GitHub API path. Returns (data, None) or (None, error text)."""
    cmd = ["gh", "api", "-H", "Accept: application/vnd.github+json", path]
    if paginate:
        cmd.insert(2, "--paginate")
    code, so, se = env.run(cmd, timeout=60)
    if code != 0:
        return None, (se or so).strip()[:200]
    try:
        vals = _parse_many(so)
    except ValueError:
        return None, "not JSON"
    if not vals:
        return None, "empty reply"
    if len(vals) > 1 and all(isinstance(v, list) for v in vals):   # --paginate prints one array per page
        return [x for v in vals for x in v], None
    return vals[0], None


def _parse_many(text: str) -> list:
    dec, i, vals = json.JSONDecoder(), 0, []
    text = text.strip()
    while i < len(text):
        val, i = dec.raw_decode(text, i)
        vals.append(val)
        while i < len(text) and text[i] in " \r\n\t":
            i += 1
    return vals


def _contents(env: Env, slug: str, path: str, ref: str):
    data, err = api(env, f"repos/{slug}/contents/{urllib.parse.quote(path)}?ref={urllib.parse.quote(ref)}")
    if not isinstance(data, dict) or data.get("type") != "file":
        return None, None
    try:
        return base64.b64decode(data.get("content", "")).decode("utf-8", "replace"), data.get("sha")
    except ValueError:
        return None, None


def required_checks(rules: list, branch: dict) -> list[dict]:
    """Required status checks from rulesets and classic branch protection: [{context, app_id}]."""
    out = []
    for r in rules or []:
        if isinstance(r, dict) and r.get("type") == "required_status_checks":
            for c in (r.get("parameters") or {}).get("required_status_checks") or []:
                out.append({"context": c.get("context"), "app_id": c.get("integration_id"), "via": "ruleset"})
    prot = (branch or {}).get("protection") or {}
    rsc = prot.get("required_status_checks") or {}
    if prot.get("enabled", True) and rsc.get("enforcement_level", "everyone") != "off":
        seen = {c["context"] for c in out}
        for c in rsc.get("checks") or []:
            if c.get("context") not in seen:
                out.append({"context": c.get("context"), "app_id": c.get("app_id"), "via": "branch protection"})
        for ctx in rsc.get("contexts") or []:
            if ctx not in seen and not any(c["context"] == ctx for c in out):
                out.append({"context": ctx, "app_id": None, "via": "branch protection"})
    return out


def review_rule(rules: list, protection: dict | None) -> dict | None:
    """The pull-request review rule that applies: required count and the stale-approval settings."""
    best = None
    for r in rules or []:
        if isinstance(r, dict) and r.get("type") == "pull_request":
            p = r.get("parameters") or {}
            cur = {"count": p.get("required_approving_review_count", 0),
                   "dismiss_stale": bool(p.get("dismiss_stale_reviews_on_push")),
                   "last_push": bool(p.get("require_last_push_approval")),
                   "code_owners": bool(p.get("require_code_owner_review")), "via": "ruleset"}
            if best is None or cur["count"] > best["count"]:
                best = cur
    rr = (protection or {}).get("required_pull_request_reviews")
    if isinstance(rr, dict):
        cur = {"count": rr.get("required_approving_review_count", 0), "dismiss_stale": bool(rr.get("dismiss_stale_reviews")),
               "last_push": bool(rr.get("require_last_push_approval")),
               "code_owners": bool(rr.get("require_code_owner_reviews")), "via": "branch protection"}
        if best is None or cur["count"] > best["count"]:
            best = cur
    return best


def check(env: Env, slug: str, branch: str | None, local_steward: str | None, local_steward_sha: str | None,
          local_policy: str | None = None) -> list[Finding]:
    out: list[Finding] = []
    repo, err = api(env, f"repos/{slug}")
    if not isinstance(repo, dict):
        return [Finding("warn", "GH_REPO_UNREADABLE", f"Couldn't read {slug} from GitHub", err or "", slug)]
    default = repo.get("default_branch") or "main"
    me, _ = api(env, "user")
    login = me.get("login") if isinstance(me, dict) else None
    if repo.get("visibility") == "public" or repo.get("private") is False:
        out.append(Finding("info", "PUBLIC_REPO", "Public repository: /ship won't commit uncommitted work",
                           "Commit your work yourself on a branch other than the default branch; /ship then pushes "
                           "it and opens the pull request.", slug, "ship-command#what-%2Fship-commits-and-pushes"))
    if repo.get("allow_auto_merge"):
        out.append(Finding("info", "AUTO_MERGE_ALLOWED", "The repository allows auto-merge",
                           "Where auto-merge is on for a pull request, the host merges once checks and reviews allow, "
                           "and a fix Claude pushes during a watch can bring that about.", slug,
                           "ship-command#when-a-watch-can-lead-to-a-merge"))

    pr = None
    if branch:
        owner = slug.split("/")[0]
        prs, err = api(env, f"repos/{slug}/pulls?state=open&head={urllib.parse.quote(owner + ':' + branch)}")
        pr = prs[0] if isinstance(prs, list) and prs else None
    base = (pr or {}).get("base", {}).get("ref") or default
    if pr:
        num = pr.get("number")
        where = f"{slug}#{num}"
        if pr.get("auto_merge"):
            out.append(Finding("risk", "AUTO_MERGE_ON", f"Auto-merge is on for pull request #{num}",
                               "GitHub merges it once checks and reviews allow, and any fix Claude pushes during the "
                               f"watch can bring that about. Turn it off: gh pr merge --disable-auto {num}", where,
                               "ship-command#when-a-watch-can-lead-to-a-merge"))
        author = (pr.get("user") or {}).get("login")
        if login and author and author != login:
            out.append(Finding("block", "NOT_YOUR_PR", f"Pull request #{num} was opened by {author}",
                               "A watch runs only on your own pull request.", where,
                               "ship-command-troubleshooting#cases-where-no-watch-can-start"))
        if any((lb or {}).get("name") == STEWARD_LABEL for lb in pr.get("labels") or []):
            out.append(Finding("block", "PR_STEWARD_ON", "PR Steward is already working on this pull request",
                               "No watch starts while the claude-pr-steward-watching label is on.", where,
                               "ship-command-troubleshooting#your-pull-request-or-branch-isn’t-ready-for-a-watch"))
    elif branch == default:
        out.append(Finding("info", "ON_DEFAULT", f"You're on the default branch ({default})",
                           "In a private repository /ship commits your work on a new branch and switches your checkout "
                           "to it; it never pushes the default branch. In a public one, commit on a branch yourself.",
                           slug, "ship-command#what-%2Fship-commits-and-pushes"))
    elif branch:
        out.append(Finding("info", "NO_PR", f"No open pull request for {branch} in {slug}",
                           "/ship opens one; /steward needs one.", slug))

    rules, _ = api(env, f"repos/{slug}/rules/branches/{urllib.parse.quote(base, safe='')}")
    rules = rules if isinstance(rules, list) else []
    bdata, _ = api(env, f"repos/{slug}/branches/{urllib.parse.quote(base, safe='')}")
    bdata = bdata if isinstance(bdata, dict) else {}
    prot, prot_err = api(env, f"repos/{slug}/branches/{urllib.parse.quote(base, safe='')}/protection")
    prot = prot if isinstance(prot, dict) else None
    checks = required_checks(rules, bdata)
    rr = review_rule(rules, prot)
    protected = bool(bdata.get("protected")) or bool(rules)

    # who must approve before your sign-in can merge
    if rr is None and not protected:
        out.append(Finding("risk", "NO_BRANCH_RULES", f"No branch rules on {base}",
                           "A watch acts with your gh and git sign-ins, so it could merge a pull request that your "
                           "branch rules let you merge without another person's approval, for example while you type a "
                           "message and its limits are off. Require pull request reviews on this branch.", f"{slug}@{base}",
                           "ship-command#when-a-watch-can-lead-to-a-merge"))
    elif rr is None and prot is None and prot_err:
        out.append(Finding("info", "REVIEWS_UNKNOWN", f"Couldn't read the required reviews on {base}",
                           "Classic branch protection details need admin access. Check that the branch requires at "
                           "least one approving review.", f"{slug}@{base}"))
    elif rr is not None and rr["count"] == 0:
        out.append(Finding("risk", "NO_REQUIRED_REVIEWS", f"{base} requires no approving review",
                           "Your sign-in can merge without another person's approval, and a watch uses your sign-in.",
                           f"{slug}@{base} ({rr['via']})", "ship-command#when-a-watch-can-lead-to-a-merge"))
    elif rr is not None:
        out.append(Finding("ok", "REQUIRED_REVIEWS", f"{base} requires {rr['count']} approving review(s) ({rr['via']})"))
        if not rr["dismiss_stale"] and not rr["last_push"]:
            out.append(Finding("warn", "STALE_APPROVALS", "Approvals survive new pushes",
                               "Neither 'Dismiss stale pull request approvals when new commits are pushed' nor 'Require "
                               "approval of the most recent reviewable push' is on, so an approval (Claude's too) can "
                               "keep counting after a watch pushes new code.", f"{slug}@{base} ({rr['via']})",
                               "approvals-github-rules#required-reviews-and-codeowners"))

    # Claude Approvals: the default branch's policy is the one that counts
    text, _ = _contents(env, slug, ".claude/approvals.yml", default)
    if text is None:
        text, _ = _contents(env, slug, ".claude/approvals.yaml", default)
    if local_policy is not None and text is not None and local_policy != text:
        out.append(Finding("info", "POLICY_DIFFERS", "Your checkout's policy file differs from the default branch's",
                           f"Approvals applies {default}'s copy, also to a pull request that changes the file; the "
                           "findings below are for that copy. Run `shipcheck policy` on yours.", ".claude/approvals.yml",
                           "approvals-policy#when-a-change-to-a-policy-file-takes-effect"))
    if local_policy is not None and text is None:
        out.append(Finding("info", "POLICY_NOT_MERGED", f"{default} has no policy file yet",
                           "Approvals reads policy files from the default branch, so yours takes effect once merged "
                           "(and starts billing then).", ".claude/approvals.yml", "approvals-setup"))
    if text is not None:
        lint = policy.lint_text(text, f"{default}:.claude/approvals.yml", root=True)
        for f in lint:
            f.where = f.where if f.where.startswith(default) else f"{default}:.claude/approvals.yml {f.where}"
        out += lint
        observing = any(f.code == "OBSERVE" for f in lint)
        ca = [c for c in checks if c["context"] == APPROVALS_CHECK]
        if not observing and not ca:
            out.append(Finding("risk", "APPROVALS_NOT_REQUIRED", f"The Claude Approvals check isn't required on {base}",
                               "The check blocks a merge only where it is a required status check. Until then the policy "
                               "reports and gates nothing.", f"{slug}@{base}",
                               "approvals-setup#enforce-your-policy-and-require-claude-approvals"))
        elif ca and all(c["app_id"] != CLAUDE_APP_ID for c in ca):
            out.append(Finding("warn", "APPROVALS_ANY_SOURCE", "The required Claude Approvals check accepts any source",
                               f"Set its source to the Claude app (ID {CLAUDE_APP_ID}); with any source, GitHub accepts a "
                               "check named Claude Approvals from elsewhere, such as a workflow.", f"{slug}@{base}",
                               "approvals-setup#set-the-source-that-github-accepts-for-claude-approvals"))
        elif ca:
            out.append(Finding("ok", "APPROVALS_REQUIRED", f"Claude Approvals is required on {base} from the Claude app"))
        approves = "claude: approves" in text.replace('"', "").replace("'", "")
        if approves and rr is not None and rr["count"] == 1:
            out.append(Finding("warn", "CLAUDE_IS_THE_APPROVAL", "Claude's approval can be GitHub's one required approval",
                               "The branch asks GitHub for one approving review and the policy lets Claude approve, so "
                               "a pull request can merge with nobody but its author looking.", f"{slug}@{base}",
                               "approvals-github-rules#merges-without-human-review"))

    # who else can change what your watch runs
    head_rules, _ = api(env, f"repos/{slug}/rules/branches/{urllib.parse.quote(branch, safe='')}") if branch else (None, None)
    restricted = any(isinstance(r, dict) and r.get("type") == "update" for r in (head_rules or []))
    collabs, cerr = api(env, f"repos/{slug}/collaborators?permission=push&per_page=100", paginate=True)
    n = len(collabs) if isinstance(collabs, list) else None
    if branch and not restricted:
        count = f": {n} account{'s' if n != 1 else ''} with write access" if n else ""
        out.append(Finding("info", "WHO_CAN_PUSH", "Who can push to your branch" + count,
                           "A watch merges other people's pushes to your branch, and merges the base branch in, with "
                           "the scripts that run by themselves, then runs your tests: all on your computer, with your "
                           "credentials. Run a watch only where you trust everyone who can push here or merge to "
                           f"{base}.", f"{slug}:{branch}", "ship-command#code-that-a-watch-runs-on-your-computer"))

    # the steward file: PR Steward reads the default branch's copy, a watch follows your checkout's
    base_text, base_sha = _contents(env, slug, STEWARD_PATH, default)
    if base_text is not None or local_steward is not None:
        if local_steward is not None and base_text is not None and local_steward_sha != base_sha:
            out.append(Finding("warn", "STEWARD_DIFFERS", "Your checkout's steward file differs from the default branch's",
                               f"During a watch Claude follows the copy in your checkout; PR Steward follows {default}'s. "
                               "Read the difference before you start a watch.", STEWARD_PATH,
                               "ship-command#save-instructions-for-watches-in-a-repository"))
        if base_text is not None and local_steward is None:
            out.append(Finding("info", "STEWARD_ON_BASE", f"{default} has a steward file your checkout doesn't",
                               "A merge of the base branch during a watch brings it in, and Claude then follows it.",
                               STEWARD_PATH, "ship-command#save-instructions-for-watches-in-a-repository"))
            out += [f for f in steward.scan_text(base_text, f"{default}:{STEWARD_PATH}") if f.level != "ok"]
    return out
