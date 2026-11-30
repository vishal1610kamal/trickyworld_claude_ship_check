"""Checks on this machine and this checkout before you type /ship or /steward. Nothing here writes anything.

Sources: code.claude.com/docs/en/ship-command, ship-command-troubleshooting, env-vars and settings pages,
read on 30 November 2026 (Claude Code v2.1.332).
"""
from __future__ import annotations

import fnmatch
import json
import os
import platform
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .report import Finding

MIN_CLAUDE, FIXED_CLAUDE = (2, 1, 330), (2, 1, 331)
MIN_GH, MIN_GIT = (2, 63, 0), (2, 38, 0)
WATCH_PUSH = "git -c core.hooksPath=/dev/null push origin HEAD"   # the form a watch writes its pushes in
FLAG_OFF_ANY = ("DISABLE_TELEMETRY", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")   # any non-empty value counts
FLAG_OFF_BOOL = ("DO_NOT_TRACK", "CLAUDE_CODE_DISABLE_FEATURE_FLAGS", "DISABLE_GROWTHBOOK")
API_HOSTS = ("gitlab.com", "bitbucket.org", "dev.azure.com")
SECRET_TOOLS = ("gitleaks", "trufflehog", "detect-secrets", "ggshield", "git-secrets", "talisman", "ripsecrets",
                "secretlint", "kingfisher", "betterleaks", "noseyparker")
HOOK_CONFIGS = (".pre-commit-config.yaml", ".pre-commit-config.yml", ".husky", "lefthook.yml", "lefthook.yaml",
                ".lefthook.yml", ".lefthook.yaml", "lefthook.toml", ".githooks", ".overcommit.yml")
SECRET_NAMES = re.compile(r"(^|/)(\.env(\..+)?|.*\.(pem|key|p12|pfx|keystore|jks)|id_(rsa|dsa|ecdsa|ed25519)[^/]*|"
                          r"[^/]*(password|passwd|secret|credential)[^/]*|\.npmrc|\.pypirc|\.netrc|\.git-credentials)$",
                          re.I)
# Well-known token formats only, so that a hit is worth reading. Values are never printed in full.
SECRET_PATTERNS = [
    ("AWS access key ID", re.compile(r"\b(AKIA|ASIA|A3T[A-Z0-9])[A-Z0-9]{16}\b")),
    ("GitHub token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-(api|admin)[0-9]{2}-[A-Za-z0-9_-]{40,}")),
    ("OpenAI API key", re.compile(r"\bsk-(proj-|svcacct-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Stripe live key", re.compile(r"\b(sk|rk)_live_[0-9a-zA-Z]{24,}")),
    ("npm token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("private key", re.compile(r"-----BEGIN ([A-Z]+ )?PRIVATE KEY-----")),
]

D_SHIP = "ship-command"
D_TROUBLE = "ship-command-troubleshooting"


@dataclass
class Env:
    """What the checks read from the outside world, so tests can replace it."""
    environ: dict = field(default_factory=lambda: dict(os.environ))
    system: str = field(default_factory=platform.system)
    home: Path = field(default_factory=Path.home)
    proc_version: str | None = None
    managed_paths: tuple = ()

    def run(self, cmd: list, cwd: str | None = None, timeout: int = 30) -> tuple[int, str, str]:
        try:
            p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                               env={**self.environ, "GH_PROMPT_DISABLED": "1", "GIT_TERMINAL_PROMPT": "0",
                                    "NO_COLOR": "1"})
            return p.returncode, p.stdout, p.stderr
        except FileNotFoundError:
            return 127, "", f"{cmd[0]}: not found"
        except subprocess.TimeoutExpired:
            return 124, "", f"{cmd[0]}: timed out"

    def wsl(self) -> bool:
        text = self.proc_version
        if text is None:
            try:
                text = Path("/proc/version").read_text()
            except OSError:
                text = ""
        return "microsoft" in text.lower()

    def managed(self) -> list[Path]:
        if self.managed_paths:
            return [Path(p) for p in self.managed_paths]
        return {"Linux": [Path("/etc/claude-code/managed-settings.json")],
                "Darwin": [Path("/Library/Application Support/ClaudeCode/managed-settings.json")],
                "Windows": [Path("C:/Program Files/ClaudeCode/managed-settings.json")]}.get(self.system, [])


def version_tuple(text: str) -> tuple | None:
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", text or "")
    return tuple(int(x) for x in m.groups()) if m else None


def _v(t: tuple) -> str:
    return ".".join(map(str, t))


# ---------------------------------------------------------------- machine

def check_platform(env: Env) -> list[Finding]:
    if env.system == "Windows":
        return [Finding("block", "NATIVE_WINDOWS", "Native Windows: no watch starts",
                        "On native Windows /ship can still review your change, but no watch starts. Run Claude Code "
                        "inside WSL, with gh 2.63+ and git 2.38+ installed there (Ubuntu's own gh package is older: "
                        "install it from GitHub's apt repository).", "", D_TROUBLE + "#cases-where-no-watch-can-start")]
    if env.wsl():
        return [Finding("ok", "WSL", "WSL: a watch can start here", "Check gh and git inside WSL, not on Windows.")]
    return [Finding("ok", "PLATFORM", f"{env.system}: a watch can start here")]


def check_versions(env: Env) -> list[Finding]:
    out = []
    code, so, se = env.run(["claude", "--version"])
    v = version_tuple(so) if code == 0 else None
    if v is None:
        out.append(Finding("block", "CLAUDE_MISSING", "Claude Code not found", "Install Claude Code v2.1.330 or later.",
                           "", D_SHIP + "#prerequisites-for-%2Fship-and-%2Fsteward"))
    elif v < MIN_CLAUDE:
        out.append(Finding("block", "CLAUDE_OLD", f"Claude Code {_v(v)} has no /ship",
                           "/ship needs v2.1.330 or later. Run `claude update`, then start claude twice: a new "
                           "feature can take a second start to show.", "", D_SHIP + "#prerequisites-for-%2Fship-and-%2Fsteward"))
    elif v < FIXED_CLAUDE:
        out.append(Finding("warn", "CLAUDE_330", f"Claude Code {_v(v)}: update to 2.1.331+",
                           "On 2.1.330 a watch can start with an old gh and then fail to push, goes on in plan mode, "
                           "ends when the session goes to the background (work can go on there without the watch's "
                           "limits), and /ship pushes your unpushed commits without asking.", "", D_SHIP))
    else:
        out.append(Finding("ok", "CLAUDE_OK", f"Claude Code {_v(v)}"))

    code, so, se = env.run(["gh", "--version"])
    v = version_tuple(so) if code == 0 else None
    if v is None:
        out.append(Finding("block", "GH_MISSING", "GitHub CLI (gh) not found",
                           "On GitHub, a watch needs gh 2.63 or later, signed in with `gh auth login`.", "",
                           D_TROUBLE + "#the-github-cli-isn’t-ready"))
    elif v < MIN_GH:
        out.append(Finding("block", "GH_OLD", f"gh {_v(v)} is too old for a watch",
                           "A watch needs gh 2.63 or later (with an older gh, no watch starts; before Claude Code "
                           "2.1.331 one starts and can't push). Distribution packages lag: Ubuntu 22.04/24.04/26.04 "
                           "ship gh 2.4.0/2.45.0/2.46.0 and Debian 12/13 ship 2.23.0/2.46.0, so install gh from "
                           "GitHub's own package repository (cli.github.com).", "", D_TROUBLE + "#a-tool-rule-or-hook-blocks-a-watch"))
    else:
        out.append(Finding("ok", "GH_OK", f"gh {_v(v)}"))

    code, so, se = env.run(["git", "--version"])
    v = version_tuple(so) if code == 0 else None
    if v is None:
        out.append(Finding("block", "GIT_MISSING", "git not found", "", ""))
    elif v < MIN_GIT:
        out.append(Finding("warn", "GIT_OLD", f"git {_v(v)} is older than 2.38",
                           "With git older than 2.38, Claude leaves merges of new commits to you, and no watch starts "
                           "on GitLab, Bitbucket or Azure DevOps.", "", D_SHIP + "#prerequisites-for-%2Fship-and-%2Fsteward"))
    else:
        out.append(Finding("ok", "GIT_OK", f"git {_v(v)}"))
    return out


def check_gh_auth(env: Env) -> list[Finding]:
    code, so, se = env.run(["gh", "auth", "status"])
    if code == 127:
        return []
    text = so + se
    if code != 0 or "Logged in" not in text:
        return [Finding("block", "GH_SIGNED_OUT", "gh isn't signed in", "Run `gh auth login`.", "",
                        D_TROUBLE + "#the-github-cli-isn’t-ready")]
    out = [Finding("ok", "GH_SIGNED_IN", "gh is signed in")]
    m = re.search(r"Token scopes: (.+)", text)
    scopes = re.findall(r"'([^']+)'", m.group(1)) if m else []
    if "workflow" in scopes:
        out.append(Finding("info", "GH_WORKFLOW_SCOPE", "Your gh token can change workflow files",
                           "A watch acts with your gh and git sign-ins, so its pushes can edit .github/workflows/.",
                           "", D_SHIP + "#what-claude-does-during-a-watch"))
    broad = [s for s in scopes if s in ("admin:org", "delete_repo", "admin:repo_hook", "admin:enterprise")]
    if broad:
        out.append(Finding("warn", "GH_BROAD_SCOPE", f"Your gh token has broad scopes: {', '.join(broad)}",
                           "A watch acts with your gh sign-in. A token with fewer scopes limits what a mistake, or "
                           "code that runs during the watch, can do.", "", D_SHIP + "#code-that-a-watch-runs-on-your-computer"))
    return out


def check_flags(env: Env, settings: list) -> list[Finding]:
    out = []
    sources = [("your shell", env.environ)] + [(f"{s['scope']} settings ({s['path']})", s["data"].get("env") or {})
                                               for s in settings if isinstance(s["data"].get("env"), dict)]
    for where, vals in sources:
        if str(vals.get("CLAUDE_CODE_DISABLE_SHIP", "")).strip() not in ("", "0", "false"):
            out.append(Finding("block", "SHIP_DISABLED", "CLAUDE_CODE_DISABLE_SHIP turns /ship and /steward off", "",
                               where, D_TROUBLE + "#%2Fship-isn’t-available-in-your-session"))
        for k in FLAG_OFF_ANY:
            if str(vals.get(k, "")) != "":
                out.append(Finding("block", "FLAGS_OFF", f"{k} hides /ship",
                                   f"{k} (any value, even 0) turns off feature-flag fetching, and /ship, /steward and "
                                   "/claude-approvals need it, except on Claude Code 2.1.331+ with a third-party "
                                   "provider or a Claude apps gateway.", where, "env-vars#features-that-need-feature-flag-fetching"))
        for k in FLAG_OFF_BOOL:
            if str(vals.get(k, "")).strip().lower() in ("1", "true", "yes", "on"):
                out.append(Finding("block", "FLAGS_OFF", f"{k} hides /ship",
                                   f"{k} turns off feature-flag fetching, which /ship and /steward need.", where,
                                   "env-vars#features-that-need-feature-flag-fetching"))
    return out


def check_path(env: Env, repo: Path | None) -> list[Finding]:
    out = []
    sep = ";" if env.system == "Windows" else ":"
    entries = env.environ.get("PATH", "").split(sep)
    for k, e in enumerate(entries, 1):
        if e.strip() == "":
            out.append(Finding("block", "PATH_EMPTY", f"Entry {k} of {len(entries)} on your PATH is empty",
                               "A stray colon on PATH keeps a watch from starting. Remove it in your shell profile and "
                               "in any env block of your Claude Code settings that sets PATH.", "",
                               D_TROUBLE + "#a-session-setting-blocks-a-watch"))
        elif not os.path.isabs(e):
            out.append(Finding("block", "PATH_RELATIVE", f"PATH entry {e!r} is relative",
                               "A relative PATH entry keeps a watch from starting; write it as a full path.", "",
                               D_TROUBLE + "#a-session-setting-blocks-a-watch"))
        elif repo is not None:
            try:
                inside = Path(e).resolve().is_relative_to(repo.resolve())
            except (OSError, ValueError):
                inside = False
            if inside:
                out.append(Finding("block", "PATH_IN_CHECKOUT", f"PATH holds a folder inside the checkout: {e}",
                                   "That happens with a virtual environment inside the repo, or starting claude through "
                                   "npx or a package script. Run `deactivate` and start claude directly.", "",
                                   D_TROUBLE + "#a-session-setting-blocks-a-watch"))
    return out or [Finding("ok", "PATH_OK", "PATH has no empty, relative or in-checkout entries")]


# ---------------------------------------------------------------- Claude Code settings

def load_settings(env: Env, repo: Path | None) -> list[dict]:
    files = [("managed", p) for p in env.managed()] + [("user", env.home / ".claude" / "settings.json")]
    if repo is not None:
        files += [("project", repo / ".claude" / "settings.json"), ("local", repo / ".claude" / "settings.local.json")]
    out = []
    for scope, p in files:
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except FileNotFoundError:
            continue
        except (OSError, ValueError) as e:
            data = {"__error__": str(e)}
        if isinstance(data, dict):
            out.append({"scope": scope, "path": str(p), "data": data})
    return out


def _rule_matches(rule: str, command: str) -> bool:
    m = re.match(r"^(Bash|PowerShell)(?:\((.*)\))?$", rule.strip())
    if not m:
        return False
    spec = m.group(2)
    if spec is None or spec.strip() in ("", "*"):
        return True
    spec = spec.strip()
    if spec.endswith(":*"):
        return command.startswith(spec[:-2])
    return fnmatch.fnmatchcase(command, spec)


def check_settings(settings: list) -> list[Finding]:
    out = []
    for s in settings:
        d, where = s["data"], f"{s['scope']}: {s['path']}"
        if "__error__" in d:
            out.append(Finding("warn", "SETTINGS_UNREADABLE", "A settings file isn't valid JSON", d["__error__"], where))
            continue
        perms = d.get("permissions") if isinstance(d.get("permissions"), dict) else {}
        if perms.get("defaultMode") == "bypassPermissions":
            out.append(Finding("block", "BYPASS_MODE", "bypassPermissions is the default mode: no watch starts",
                               "Switch to a mode other than bypassPermissions or plan. For an unattended watch, Anthropic "
                               "suggests auto mode.", where, D_TROUBLE + "#a-session-setting-blocks-a-watch"))
        for rule in perms.get("deny") or []:
            for cmd in ("git push origin main", "git commit -m x", "gh pr view"):
                if isinstance(rule, str) and _rule_matches(rule, cmd):
                    out.append(Finding("block", "DENY_BLOCKS_WATCH", f"Deny rule {rule!r} keeps a watch from starting",
                                       f"A watch needs gh, git commit and git push; this rule forbids `{cmd}`. /ship "
                                       "leaves those steps to you.", where, D_SHIP + "#permission-rules-and-hooks-that-apply-to-%2Fship-and-%2Fsteward"))
                    break
        for rule in perms.get("ask") or []:
            if not isinstance(rule, str):
                continue
            plain, watch = _rule_matches(rule, "git push origin main"), _rule_matches(rule, WATCH_PUSH)
            if plain and not watch:
                out.append(Finding("warn", "ASK_MISSES_WATCH", f"Ask rule {rule!r} adds no prompt during a watch",
                                   "A watch writes its pushes as `git -c core.hooksPath=/dev/null push`, which this rule "
                                   "doesn't match. An ask rule on Bash(git *) does match, and the watch then waits at "
                                   "each prompt, in auto mode too.", where,
                                   D_SHIP + "#permission-rules-and-hooks-that-apply-to-%2Fship-and-%2Fsteward"))
            elif watch:
                out.append(Finding("info", "ASK_HOLDS_WATCH", f"Ask rule {rule!r} makes a watch wait at each push",
                                   "This matches the watch's own git commands, so Claude waits for you at each "
                                   "prompt, including in auto mode.", where))
        hooks = d.get("hooks") if isinstance(d.get("hooks"), dict) else {}
        for event in ("PreToolUse", "PermissionRequest"):
            for entry in hooks.get(event) or []:
                matcher = entry.get("matcher", "") if isinstance(entry, dict) else ""
                hits_bash = matcher in ("", "*") or "Bash" in str(matcher) or ".*" in str(matcher)
                if not hits_bash:
                    continue
                if s["scope"] == "project":
                    out.append(Finding("block", "PROJECT_HOOK", f"A project {event} hook could approve commands",
                                       "No watch starts where the checkout's .claude/settings.json sets a PreToolUse or "
                                       "PermissionRequest hook on shell commands.", where,
                                       D_TROUBLE + "#a-tool-rule-or-hook-blocks-a-watch"))
                else:
                    out.append(Finding("info", "OWN_HOOK", f"Your {event} hook runs during a watch",
                                       "Your Claude Code hooks run without asking during a watch, and may run a file "
                                       "Claude has edited. They don't see the gh and git commands Claude Code runs "
                                       "itself.", where, D_SHIP + "#code-that-a-watch-runs-on-your-computer"))
                break
        so = d.get("skillOverrides") if isinstance(d.get("skillOverrides"), dict) else {}
        for name in ("ship-local", "steward"):
            if so.get(name) == "off":
                out.append(Finding("block", "SKILL_OFF", f"skillOverrides turns {name} off", "", where,
                                   D_TROUBLE + "#a-skilloverrides-entry-turns-off-%2Fship-or-%2Fsteward"))
        if d.get("disableBundledSkills"):
            out.append(Finding("block", "BUNDLED_OFF", "disableBundledSkills hides /ship", "", where,
                               D_TROUBLE + "#%2Fship-isn’t-available-in-your-session"))
        denied = ((d.get("sandbox") or {}).get("network") or {}).get("deniedDomains") or []
        if denied:
            out.append(Finding("info", "DENIED_DOMAINS", f"sandbox.network.deniedDomains: {', '.join(map(str, denied))}",
                               "On GitLab, Bitbucket or Azure DevOps, a denied host keeps Claude Code from reading its "
                               "web API with git's sign-in; the watch's own git commands still reach it.", where,
                               D_SHIP + "#checks-and-comments-on-gitlab-bitbucket-and-azure-devops"))
    return out


# ---------------------------------------------------------------- the checkout

def git(env: Env, repo: Path, *args) -> str | None:
    code, so, _ = env.run(["git", *args], cwd=str(repo))
    return so.strip() if code == 0 else None


def find_repo(env: Env, start: Path) -> Path | None:
    top = git(env, start, "rev-parse", "--show-toplevel")
    return Path(top) if top else None


def check_hooks(env: Env, repo: Path) -> list[Finding]:
    hooks_dir = git(env, repo, "rev-parse", "--git-path", "hooks")
    custom = git(env, repo, "config", "--get", "core.hooksPath")
    hdir = Path(custom).expanduser() if custom else (repo / hooks_dir if hooks_dir else None)
    if hdir is not None and not hdir.is_absolute():
        hdir = repo / hdir
    active, texts = [], []
    if hdir is not None and hdir.is_dir():
        for p in sorted(hdir.iterdir()):
            if p.is_file() and not p.name.endswith(".sample") and (os.access(p, os.X_OK) or os.name == "nt"):
                active.append(p.name)
                try:
                    texts.append(p.read_text(errors="replace")[:200_000])
                except OSError:
                    pass
    configs = [c for c in HOOK_CONFIGS if (repo / c).exists()]
    for c in configs:
        p = repo / c
        files = [p] if p.is_file() else [x for x in p.rglob("*") if x.is_file()][:50]
        for f in files:
            try:
                texts.append(f.read_text(errors="replace")[:200_000])
            except OSError:
                pass
    if not active and not configs:
        return [Finding("ok", "NO_HOOKS", "No git hooks or hook managers found", "")]
    blob = "\n".join(texts).lower()
    scanners = sorted({t for t in SECRET_TOOLS if t in blob})
    names = (f"hooks in {hdir}: {', '.join(active)}" if active else "") + \
            ("; " if active and configs else "") + (f"hook configs: {', '.join(configs)}" if configs else "")
    detail = ("During a watch, Claude's fetches, merges, commits and pushes run as `git -c core.hooksPath=/dev/null "
              "...`, so these hooks don't run on them (/ship's own first commit and push still run them). " + names + ".")
    if scanners:
        return [Finding("risk", "HOOKS_SKIPPED_SECRETS", f"Your secret scanner won't see a watch's commits ({', '.join(scanners)})",
                        detail + " Keep a server-side check: GitHub push protection, or a required CI job that scans "
                        "for secrets.", str(repo), D_SHIP + "#permission-rules-and-hooks-that-apply-to-%2Fship-and-%2Fsteward",
                        {"hooks": active, "configs": configs, "scanners": scanners})]
    return [Finding("warn", "HOOKS_SKIPPED", "A watch skips your git hooks", detail, str(repo),
                    D_SHIP + "#permission-rules-and-hooks-that-apply-to-%2Fship-and-%2Fsteward",
                    {"hooks": active, "configs": configs})]


def remote_info(env: Env, repo: Path) -> dict:
    branch = git(env, repo, "symbolic-ref", "--quiet", "--short", "HEAD")
    remote = None
    if branch:
        remote = git(env, repo, "config", "--get", f"branch.{branch}.pushRemote") or \
            git(env, repo, "config", "--get", "remote.pushDefault") or \
            git(env, repo, "config", "--get", f"branch.{branch}.remote")
    remotes = (git(env, repo, "remote") or "").split()
    remote = remote or ("origin" if "origin" in remotes else (remotes[0] if remotes else None))
    url = git(env, repo, "remote", "get-url", remote) if remote else None
    host, scheme, slug = None, None, None
    if url:
        m = re.match(r"^(https?)://(?:[^@/]+@)?([^/:]+)(?::\d+)?/(.+?)(?:\.git)?/?$", url)
        s = re.match(r"^(?:ssh://)?(?:[^@]+@)?([^:/]+)[:/](.+?)(?:\.git)?/?$", url)
        if m:
            scheme, host, slug = m.group(1), m.group(2).lower(), m.group(3)
        elif s:
            scheme, host, slug = "ssh", s.group(1).lower(), s.group(2)
    return {"branch": branch, "remote": remote, "url": url, "host": host, "scheme": scheme, "slug": slug}


def check_remote(env: Env, repo: Path, info: dict) -> list[Finding]:
    host, scheme = info["host"], info["scheme"]
    if not info["url"]:
        return [Finding("block", "NO_REMOTE", "This checkout has no remote", "/ship needs a remote to push to.", str(repo))]
    if host == "github.com":
        return [Finding("ok", "GITHUB", f"Remote {info['remote']} is on github.com")]
    api_host = next((h for h in API_HOSTS if host == h or host.endswith("." + h)), None)
    if api_host and scheme == "https":
        return [Finding("risk", "HOST_API_READS", f"Claude Code will read {api_host}'s API with git's stored sign-in",
                        f"Your branch pushes to {info['url']} over https. On a watch, Claude Code asks git for the "
                        f"sign-in it keeps for {api_host} and sends it in GET requests to the host's web API, without "
                        "asking you first, as soon as you run /ship or /steward and until the watch ends. To prevent it, "
                        "switch the remote to SSH or add the host to sandbox.network.deniedDomains.", info["remote"],
                        D_SHIP + "#checks-and-comments-on-gitlab-bitbucket-and-azure-devops")]
    if api_host:
        return [Finding("info", "HOST_SSH", f"{api_host} over SSH: Claude Code won't read its web API",
                        "A watch on this host works with git alone: it merges and pushes, but has no command to reply to "
                        "comments, re-run a check or read CI logs. Watch those yourself.", info["remote"],
                        D_SHIP + "#watch-a-branch-on-another-host")]
    return [Finding("info", "OTHER_HOST", f"Remote host {host}",
                    "On GitHub Enterprise, /ship opens no pull request: open it yourself, then run /ship. Run "
                    "`gh auth login --hostname HOST` first.", info["remote"], D_TROUBLE + "#github-enterprise-and-forks")]


def check_pending(env: Env, repo: Path, max_bytes: int = 1_000_000) -> list[Finding]:
    """Uncommitted files /ship would commit: secret-looking names (what /ship itself checks) and token formats
    inside them (what it doesn't)."""
    changed = (git(env, repo, "diff", "HEAD", "--name-only") or "").splitlines()
    untracked = (git(env, repo, "ls-files", "--others", "--exclude-standard") or "").splitlines()
    names = sorted(set(changed + untracked))
    out = []
    bad_names = [n for n in names if SECRET_NAMES.search(n)]
    if bad_names:
        out.append(Finding("info", "SECRET_NAMES", "Uncommitted files whose names suggest secrets",
                           f"{', '.join(bad_names[:8])}. In a repository that isn't public, /ship then commits and "
                           "pushes nothing; set them aside with `git stash push -u -- <file>`.", str(repo),
                           D_TROUBLE + "#public-repositories-and-files-that-%2Fship-doesn’t-commit"))
    added: dict[str, list[tuple[int, str]]] = {}
    diff = git(env, repo, "diff", "HEAD", "-U0", "--no-color", "--no-ext-diff") or ""
    cur, line_no = None, 0
    for line in diff.splitlines():
        if line.startswith("+++ "):
            cur = line[6:] if line.startswith("+++ b/") else None
        elif line.startswith("@@"):
            m = re.search(r"\+(\d+)", line)
            line_no = int(m.group(1)) if m else 0
        elif line.startswith("+") and cur:
            added.setdefault(cur, []).append((line_no, line[1:]))
            line_no += 1
    for n in untracked:
        p = repo / n
        try:
            if p.is_file() and p.stat().st_size <= max_bytes:
                data = p.read_bytes()
                if b"\0" not in data[:8000]:
                    added[n] = list(enumerate(data.decode("utf-8", "replace").splitlines(), 1))
        except OSError:
            continue
    hits = []
    for name, lines in added.items():
        for no, text in lines:
            for kind, rx in SECRET_PATTERNS:
                m = rx.search(text)
                if m:
                    val = m.group(0)
                    hits.append(f"{name}:{no} {kind} ({val[:4]}…{len(val)} chars)")
                    break
    if hits:
        out.append(Finding("risk", "SECRET_CONTENT", f"{len(hits)} token-like value(s) in uncommitted changes",
                           "/ship looks for secrets by file name only, and a watch's commits skip your git hooks. "
                           + "; ".join(hits[:6]) + (" …" if len(hits) > 6 else ""), str(repo),
                           D_SHIP + "#prerequisites-for-%2Fship-and-%2Fsteward", {"hits": hits}))
    if not out:
        out.append(Finding("ok", "PENDING_CLEAN", f"{len(names)} uncommitted file(s), no secret-looking names or tokens"))
    return out


def check_branch(env: Env, repo: Path, info: dict) -> list[Finding]:
    out = []
    if not info["branch"]:
        out.append(Finding("block", "DETACHED", "Detached HEAD", "Check out a branch first.", str(repo),
                           D_TROUBLE + "#branches-that-%2Fship-can’t-commit-to-or-push"))
        return out
    gitdir = git(env, repo, "rev-parse", "--git-dir") or ".git"
    gd = Path(gitdir) if os.path.isabs(gitdir) else repo / gitdir
    if (gd / "rebase-merge").exists() or (gd / "rebase-apply").exists():
        out.append(Finding("block", "REBASING", "A rebase is in progress", "Finish it first.", str(repo),
                           D_TROUBLE + "#branches-that-%2Fship-can’t-commit-to-or-push"))
    if (gd / "MERGE_HEAD").exists() or (gd / "CHERRY_PICK_HEAD").exists():
        out.append(Finding("info", "MERGING", "A merge or cherry-pick is in progress",
                           "/ship doesn't commit your uncommitted work onto an open pull request while one is.", str(repo)))
    default = git(env, repo, "symbolic-ref", "--quiet", "--short", f"refs/remotes/{info['remote']}/HEAD") if info["remote"] else None
    if default and default.split("/", 1)[-1] == info["branch"]:
        out.append(Finding("info", "ON_DEFAULT", f"You're on the default branch ({info['branch']})",
                           "In a private repository /ship commits on a new branch and switches your checkout to it; "
                           "it never pushes the default branch.", str(repo), D_SHIP + "#what-%2Fship-commits-and-pushes"))
    return out or [Finding("ok", "BRANCH_OK", f"On branch {info['branch']}")]


def policy_files(repo: Path) -> list[Path]:
    out = []
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "vendor", ".venv", "venv", "dist", "build")]
        if Path(dirpath).name == ".claude":
            for n in ("approvals.yml", "approvals.yaml"):
                if n in filenames:
                    out.append(Path(dirpath) / n)
    return sorted(out)
