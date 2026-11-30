"""Findings and how they are printed."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field

DOCS = "https://code.claude.com/docs/en/"

# block: /ship or a watch won't start, or Approvals refuses a file
# risk:  a way for code to merge unreviewed, for a secret to go up unchecked, or for other people's code to run
# warn:  worth fixing; info: worth knowing; ok: checked and fine
LEVELS = ("block", "risk", "warn", "info", "ok")
_LABEL = {"block": "BLOCK", "risk": "RISK ", "warn": "WARN ", "info": "INFO ", "ok": "OK   "}


@dataclass
class Finding:
    level: str
    code: str
    title: str
    detail: str = ""
    where: str = ""
    doc: str = ""
    data: dict = field(default_factory=dict)

    def __post_init__(self):
        if self.level not in LEVELS:
            raise ValueError(f"unknown level {self.level!r}")
        if self.doc and not self.doc.startswith("http"):
            self.doc = DOCS + self.doc


def worst(findings: list[Finding]) -> str:
    for level in LEVELS:
        if any(f.level == level for f in findings):
            return level
    return "ok"


def exit_code(findings: list[Finding]) -> int:
    """0 when nothing blocks and nothing is a risk, 1 otherwise."""
    return 1 if any(f.level in ("block", "risk") for f in findings) else 0


def render_text(sections: list[tuple[str, list[Finding]]], verbose: bool = False) -> str:
    out = []
    for name, findings in sections:
        if not findings:
            continue
        out.append(f"== {name}")
        order = sorted(findings, key=lambda f: LEVELS.index(f.level))
        for f in order:
            if f.level == "ok" and not verbose:
                continue
            where = f" [{f.where}]" if f.where else ""
            out.append(f"{_LABEL[f.level]} {f.title}{where}")
            if f.detail:
                for line in _wrap(f.detail, 100):
                    out.append(f"      {line}")
            if f.doc and (verbose or f.level in ("block", "risk", "warn")):
                out.append(f"      see {f.doc}")
        hidden = sum(1 for f in findings if f.level == "ok")
        if hidden and not verbose:
            out.append(f"OK    {hidden} check(s) passed (-v lists them)")
        out.append("")
    counts = {lv: sum(1 for _, fs in sections for f in fs if f.level == lv) for lv in LEVELS}
    out.append("Summary: " + ", ".join(f"{counts[lv]} {lv}" for lv in LEVELS))
    return "\n".join(out)


def render_json(sections: list[tuple[str, list[Finding]]]) -> str:
    return json.dumps({name: [asdict(f) for f in fs] for name, fs in sections}, indent=1, ensure_ascii=False)


def _wrap(text: str, width: int) -> list[str]:
    lines = []
    for para in text.split("\n"):
        cur = ""
        for word in para.split(" "):
            if cur and len(cur) + 1 + len(word) > width:
                lines.append(cur)
                cur = word
            else:
                cur = f"{cur} {word}" if cur else word
        lines.append(cur)
    return lines
