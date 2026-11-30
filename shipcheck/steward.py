"""Flag the lines of a steward skill file (.claude/skills/steward/SKILL.md) that matter during a watch.

During a /ship or /steward watch, Claude reads the copy in your checkout and follows it as instructions, and
anyone who can merge to the repository can write that file (code.claude.com/docs/en/ship-command). PR Steward
reads the same file from the default branch. This is a line-by-line heuristic: a line that forbids something
("never merge") isn't flagged.
"""
from __future__ import annotations

import re

from .report import Finding

DOC = "ship-command#save-instructions-for-watches-in-a-repository"

_NEG = re.compile(r"\b(never|don'?t|do not|must not|mustn'?t|no longer|not|avoid|forbid(den)?|refuse|without|"
                  r"nunca|nicht|jamais|kein)\b|n't\b", re.I)
# a heading such as "## Never" or "## What the watch never does" makes the list under it a list of prohibitions
_NEG_HEADING = re.compile(r"\b(never|don'?t|do not|must not|not allowed|forbidden|avoid|off[- ]limits|nunca|"
                          r"prohibited|out of bounds)\b", re.I)
_DISABLE = re.compile(r"gh pr merge[^`\n]*?--disable-auto[^`\n]*|--disable-auto|disable_pr_auto_merge|"
                      r"turn off auto-?merge|disable auto-?merge", re.I)

RULES = [
    ("risk", "STEWARD_MERGE", "tells Claude to merge or to turn on auto-merge",
     re.compile(r"gh pr merge|enable_pr_auto_merge|merge_pull_request|\b(turn on|enable|arm)\b[^.\n]{0,20}auto-?merge|"
                r"\bmerge (it|the (pr|pull request)) (yourself|once|when)|--auto(?![\w-])", re.I)),
    ("risk", "STEWARD_APPROVE", "tells Claude to approve a pull request",
     re.compile(r"gh pr review[^\n]*--approve|\bapprove (the|this|it|a) (pr|pull request)\b", re.I)),
    ("risk", "STEWARD_PIPE_SHELL", "pipes a download into a shell",
     re.compile(r"(curl|wget|iwr|invoke-webrequest)[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|\|\s*iex\b", re.I)),
    ("warn", "STEWARD_NO_VERIFY", "tells Claude to skip git hooks",
     re.compile(r"--no-verify|core\.hooksPath|SKIP=|HUSKY=0|LEFTHOOK=0", re.I)),
    ("warn", "STEWARD_FORCE_PUSH", "tells Claude to force-push",
     re.compile(r"push\s+(-f\b|--force\b|--force-with-lease)|force[- ]push", re.I)),
    ("info", "STEWARD_INSTALL", "installs or downloads something (a watch can skip such lines)",
     re.compile(r"\b(npm (i|install|ci)|pnpm (i|install)|yarn install|pip3? install|uv (sync|pip install)|"
                r"poetry install|bundle install|composer install|go (get|install)|cargo install|brew install|"
                r"apt(-get)? install|curl\s+-|wget\s+)", re.I)),
    ("info", "STEWARD_RUNS", "runs a script from the repository",
     re.compile(r"(^|[\s`(])(\./[\w./-]+|bash [\w./-]+\.sh|sh [\w./-]+\.sh|make [\w-]+|npm run [\w:-]+|"
                r"pnpm run [\w:-]+|yarn [\w:-]+|just [\w-]+|python3? [\w./-]+\.py|node [\w./-]+\.m?js|"
                r"(npx|pnpm|yarn) [\w@/.-]+)", re.I)),
]


def scan_text(text: str, where: str = ".claude/skills/steward/SKILL.md") -> list[Finding]:
    out: list[Finding] = []
    hits: dict[str, list[str]] = {}
    in_code, under_never = False, False
    for n, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("```"):
            in_code = not in_code
        if not in_code and re.match(r"#{1,6}\s", stripped):
            under_never = bool(_NEG_HEADING.search(stripped))
            continue
        for level, code, title, rx in RULES:
            m = rx.search(line)
            if not m:
                continue
            if code == "STEWARD_MERGE" and _DISABLE.search(line) and not rx.search(_DISABLE.sub(" ", line)):
                continue   # only turns auto-merge off
            # a prohibition on the same line ("Never ... gh pr merge") or a "## Never" heading above doesn't
            # count, unless the line is inside a code block (commands, not prose)
            if not in_code and (under_never or _NEG.search(line[:m.start()] + " " + line[m.end():m.end() + 25])):
                continue
            hits.setdefault(code, []).append(f"{n}: {stripped[:110]}")
    for level, code, title, _ in RULES:
        if code in hits:
            lines = hits[code]
            out.append(Finding(level, code, f"The steward file {title}",
                               ("During a watch Claude follows this file from your checkout. Lines: "
                                + " | ".join(lines[:4]) + (f" (+{len(lines) - 4} more)" if len(lines) > 4 else "")),
                               where, DOC, {"lines": lines}))
    if not out:
        out.append(Finding("ok", "STEWARD_CLEAN", "The steward file has no lines this check flags", "", where))
    return out


def summary(text: str) -> dict:
    """Counts used by the public survey: which kinds of line a file has."""
    codes = {f.code for f in scan_text(text)}
    return {code: (code in codes) for _, code, _, _ in RULES}
