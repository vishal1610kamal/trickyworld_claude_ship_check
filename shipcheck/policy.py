"""Read a Claude Approvals policy file (.claude/approvals.yml, version 1) and say where a pull request can merge
with less review than the file seems to ask for.

Every check comes from Anthropic's documentation (code.claude.com/docs/en/approvals-policy, approvals,
approvals-github-rules, approvals-setup), read on 30 November 2026. This is a security lint, not a full
validator: the "Claude Approvals" check on a pull request that changes the file is the authority on whether
Approvals accepts it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from . import yamlmini
from .report import Finding

TOP_KEYS = {"version", "rules", "mode", "nested", "run", "locals"}
RULE_KEYS = {"purpose", "paths", "verdict", "if", "override", "advisory", "reuse", "findings", "use", "mode",
             "nested", "run"}
OVERRIDE_KEYS = {"if", "verdict", "reuse", "findings", "purpose", "use"}
VERDICT_KEYS = {"claude", "seats", "max_age"}
CLAUDE_VALUES = ("approves", "comments", "blocks")
STRICTNESS = {"approves": 0, "comments": 1, "blocks": 2}
_MAX_AGE = re.compile(r"[1-9][0-9]*[smhd]$")
_OPS = ("!=", "<=", ">=", "=", "<", ">")

D_POLICY = "approvals-policy"
D_RULES = "approvals-github-rules#merges-without-human-review"


# ---------------------------------------------------------------- conditions

@dataclass
class Cond:
    kind: str                      # "and", "or", "atom", "const"
    children: list = field(default_factory=list)
    quant: str = ""                # "ANY", "ALL" or ""
    name: str = ""
    op: str = ""
    value: str = ""
    const: bool = True
    text: str = ""

    def atoms(self):
        if self.kind == "atom":
            yield self
        for c in self.children:
            yield from c.atoms()


class CondError(ValueError):
    pass


def _tokens(s: str) -> list:
    out, atom, word = [], "", ""
    i = 0

    def end_word():
        nonlocal atom, word
        if word in ("AND", "OR"):
            if atom.strip():
                out.append(("atom", atom.strip()))
            out.append(("op", word))
            atom = ""
        else:
            atom += word
        word = ""

    while i < len(s):
        c = s[i]
        if c in "'\"":
            j = i + 1
            while j < len(s) and s[j] != c:
                j += 1
            if j >= len(s):
                raise CondError("a quote isn't closed")
            word += s[i:j + 1]
            i = j + 1
            continue
        if c == "[":
            depth, j, q = 0, i, None
            while j < len(s):
                ch = s[j]
                if q:
                    if ch == q:
                        q = None
                elif ch in "'\"":
                    q = ch
                elif ch == "[":
                    depth += 1
                elif ch == "]":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            if j >= len(s):
                raise CondError("a [ isn't closed")
            word += s[i:j + 1]
            i = j + 1
            continue
        if c == "(":
            if word and not word[-1].isspace():   # a call: claude/code_review(level=deep)
                depth, j = 0, i
                while j < len(s):
                    if s[j] == "(":
                        depth += 1
                    elif s[j] == ")":
                        depth -= 1
                        if depth == 0:
                            break
                    j += 1
                if j >= len(s):
                    raise CondError("a ( isn't closed")
                word += s[i:j + 1]
                i = j + 1
                continue
            end_word()
            if atom.strip():
                raise CondError(f"unexpected ( after {atom.strip()!r}")
            out.append(("(", "("))
            i += 1
            continue
        if c == ")":
            end_word()
            if atom.strip():
                out.append(("atom", atom.strip()))
            atom = ""
            out.append((")", ")"))
            i += 1
            continue
        if c.isspace():
            end_word()
            atom += " "
            i += 1
            continue
        word += c
        i += 1
    end_word()
    if atom.strip():
        out.append(("atom", atom.strip()))
    return out


def _atom(text: str) -> Cond:
    t = text.strip()
    if t in ("true", "false"):
        return Cond("const", const=(t == "true"), text=t)
    quant = ""
    m = re.match(r"(ANY|ALL)\s+(.*)$", t)
    if m:
        quant, t = m.group(1), m.group(2)
    depth, q, k = 0, None, 0
    while k < len(t):
        ch = t[k]
        if q:
            if ch == q:
                q = None
        elif ch in "'\"":
            q = ch
        elif ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif depth == 0:
            for op in _OPS:
                if t.startswith(op, k):
                    name, value = t[:k].strip(), t[k + len(op):].strip()
                    if not name or not value:
                        raise CondError(f"a comparison needs a name and a value: {text!r}")
                    return Cond("atom", quant=quant, name=name, op=op, value=value.strip("'\""), text=text)
        k += 1
    raise CondError(f"no operator in {text!r}")


def parse_condition(value, locals_: dict | None = None) -> Cond:
    """Parse an `if` value: true, false or a condition string. `@name` locals are filled in first."""
    if isinstance(value, bool):
        return Cond("const", const=value, text=str(value).lower())
    if not isinstance(value, str):
        raise CondError(f"a condition is true, false or a quoted string, not {type(value).__name__}")
    text = _fill_locals(value, locals_ or {})
    toks = _tokens(text)
    pos = 0

    def expr() -> Cond:
        nonlocal pos
        parts, ops = [term()], set()
        while pos < len(toks) and toks[pos][0] == "op":
            ops.add(toks[pos][1])
            pos += 1
            parts.append(term())
        if len(ops) > 1:
            raise CondError("AND and OR at one level need parentheses")
        if not ops:
            return parts[0]
        return Cond("and" if ops == {"AND"} else "or", children=parts)

    def term() -> Cond:
        nonlocal pos
        if pos >= len(toks):
            raise CondError("the condition ends too early")
        kind, val = toks[pos]
        if kind == "(":
            pos += 1
            c = expr()
            if pos >= len(toks) or toks[pos][0] != ")":
                raise CondError("a ( isn't closed")
            pos += 1
            return c
        if kind == "atom":
            pos += 1
            return _atom(val)
        raise CondError(f"unexpected {val!r}")

    c = expr()
    if pos != len(toks):
        raise CondError(f"unexpected {toks[pos][1]!r}")
    c.text = value
    return c


def _render_local(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, list):
        return "[" + ", ".join(f"'{x}'" if str(x).startswith("!") else str(x) for x in v) + "]"
    if isinstance(v, str):
        return f"({v})" if (" AND " in v or " OR " in v) else v
    raise CondError("a local used in a condition must hold text, a number, true/false or a list")


def _fill_locals(text: str, locals_: dict) -> str:
    def sub(m):
        if m.start() > 0 and text[m.start() - 1] == "\\":
            return m.group(0)
        name = m.group(1)
        if name not in locals_:
            raise CondError(f"unknown local @{name}")
        return _render_local(locals_[name])
    for _ in range(8):  # locals can name locals
        new = re.sub(r"@([A-Za-z_][\w-]*)", sub, text)
        if new == text:
            return new
        text = new
    return text


def _base(name: str) -> str:
    return name.split("(")[0].split(".")[0]


def reads_classifier(a: Cond) -> bool:
    return _base(a.name).startswith(("claude/", "repo/"))


def is_review_answer(a: Cond) -> bool:
    """An atom that is only true once Code Review has given an answer (not `= error` / `= incomplete`)."""
    return _base(a.name) == "claude/code_review" and not (a.op == "=" and a.value in ("error", "incomplete"))


def requires(c: Cond | None, pred) -> bool:
    """True when every way for `c` to be true includes an atom for which `pred` holds."""
    if c is None:
        return False
    if c.kind == "atom":
        return pred(c)
    if c.kind == "const":
        return not c.const   # false is never true
    if c.kind == "and":
        return any(requires(ch, pred) for ch in c.children)
    return all(requires(ch, pred) for ch in c.children)


def _and(a: Cond | None, b: Cond | None) -> Cond | None:
    if a is None:
        return b
    if b is None:
        return a
    return Cond("and", children=[a, b], text=f"({a.text}) AND ({b.text})")


# ---------------------------------------------------------------- paths

def _seg_re(seg: str) -> str:
    out, i = "", 0
    while i < len(seg):
        c = seg[i]
        if c == "*":
            out += "[^/]*"
        elif c == "?":
            out += "[^/]"
        elif c == "[":
            j = seg.find("]", i + 1)
            if j < 0:
                out += re.escape(c)
            else:
                body = seg[i + 1:j].replace("\\", "\\\\")
                out += f"[{body}]"
                i = j
        elif c == "{":
            j = seg.find("}", i + 1)
            if j < 0:
                out += re.escape(c)
            else:
                out += "(?:" + "|".join(_seg_re(alt) for alt in seg[i + 1:j].split(",")) + ")"
                i = j
        elif c == "\\" and i + 1 < len(seg):
            out += re.escape(seg[i + 1])
            i += 1
        else:
            out += re.escape(c)
        i += 1
    return out


def glob_re(pattern: str) -> re.Pattern:
    """Approvals path patterns: * within a folder, ** across folders (dot folders too), dir/** matches dir."""
    segs = pattern.split("/")
    rx = ""
    for k, seg in enumerate(segs):
        last = k == len(segs) - 1
        if seg == "**":
            if last:
                rx = rx[:-1] + "(?:/.*)?" if k > 0 else ".*"
            else:
                rx += "(?:[^/]+/)*"
        else:
            rx += _seg_re(seg) + ("" if last else "/")
    return re.compile(f"^{rx}$")


def path_matches(paths: list, path: str) -> bool:
    inc = [p for p in paths if isinstance(p, str) and not p.startswith("!")]
    exc = [p[1:] for p in paths if isinstance(p, str) and p.startswith("!")]
    return any(glob_re(p).match(path) for p in inc) and not any(glob_re(p).match(path) for p in exc)


# ---------------------------------------------------------------- people and verdicts

def _people(v, locals_: dict) -> list:
    items = v if isinstance(v, list) else [v]
    out = []
    for x in items:
        x = str(x)
        neg = x.startswith("!")
        core = x[1:] if neg else x
        if core.startswith("@") and core[1:] in locals_:
            val = locals_[core[1:]]
            for y in (val if isinstance(val, list) else [val]):
                out.append(("!" if neg else "") + str(y))
        else:
            out.append(x)
    return out


def admits(people: list, what: str) -> bool:
    inc = [p for p in people if not p.startswith("!")]
    exc = {p[1:] for p in people if p.startswith("!")}
    if what == "author":
        if "pr/authors" in exc or inc == ["nobody"]:
            return False
        return any(p in ("humans", "everyone", "pr/authors", "pr/opened_by") for p in inc)
    if what == "member-author":   # a team or login that can include the author
        if "pr/authors" in exc:
            return False
        return any(p not in ("humans", "everyone", "bots", "nobody", "pr/authors", "pr/opened_by")
                   and not p.startswith("bot:") for p in inc)
    if what == "claude":
        if "bot:claude" in exc or "bots" in exc:
            return False
        return any(p in ("bots", "everyone", "bot:claude") for p in inc)
    if what == "bots":
        return any(p in ("bots", "everyone") or p.startswith("bot:") for p in inc if f"!{p}" not in people)
    raise ValueError(what)


@dataclass
class Verdict:
    claude: str
    sets: list                     # [(count, [people])]
    where: str
    cond: Cond | None              # what has to hold for this verdict to be chosen
    lighter_than_rule: bool = False
    enforced: bool = True
    rule: tuple = ()

    def need(self) -> int:
        """People other than the author (and Claude's approval) still needed: a lower bound."""
        need = 0
        for count, people in self.sets:
            fill = (1 if admits(people, "author") else 0)
            fill += 1 if (self.claude == "approves" and admits(people, "claude")) else 0
            need = max(need, count - fill)
        return max(need, 0)

    def total(self) -> int:
        return max((c for c, _ in self.sets), default=0)


def _seats(seats, locals_: dict) -> list:
    if isinstance(seats, str) and seats.startswith("@"):
        seats = locals_.get(seats[1:], seats)
    if isinstance(seats, bool) or seats is None:
        raise ValueError("seats is a number from 0 to 16 or a list of sets")
    if isinstance(seats, int):
        if not 0 <= seats <= 16:
            raise ValueError("seats is 0 to 16")
        return [(seats, ["humans"])] if seats else []
    if not isinstance(seats, list):
        raise ValueError("seats is a number from 0 to 16 or a list of sets")
    if len(seats) > 8:
        raise ValueError("at most 8 sets in one seats")
    out = []
    for s in seats:
        if isinstance(s, str) and s.startswith("@"):
            s = locals_.get(s[1:], s)
        if not isinstance(s, dict) or set(s) - {"count", "from"} or "count" not in s or "from" not in s:
            raise ValueError("each set in seats has count and from")
        c = s["count"]
        if isinstance(c, bool) or not isinstance(c, int) or not 1 <= c <= 16:
            raise ValueError("a set's count is 1 to 16")
        out.append((c, _people(s["from"], locals_)))
    return out


# ---------------------------------------------------------------- the lint

def _resolve(v, locals_: dict, depth: int = 0):
    if depth > 8:
        return v
    if isinstance(v, str) and v.startswith("@") and v[1:] in locals_:
        return _resolve(locals_[v[1:]], locals_, depth + 1)
    return v


def _expand_rule(rule: dict, locals_: dict) -> dict:
    r = dict(rule)
    for name in r.pop("use", None) or []:
        m = _resolve(name, locals_)
        if not isinstance(m, dict):
            raise ValueError(f"use names a local that isn't a map: {name}")
        for k, v in m.items():
            if k not in ("verdict", "override", "if", "paths", "reuse", "advisory", "findings"):
                raise ValueError(f"use can't copy {k!r}")
            if k not in r:
                r[k] = v
            elif isinstance(v, dict) and isinstance(r[k], dict) and k in ("verdict", "findings", "reuse"):
                r[k] = {**v, **r[k]}
    for k in ("paths", "verdict", "override"):
        if k in r:
            r[k] = _resolve(r[k], locals_)
    if isinstance(r.get("paths"), list):
        paths = []
        for p in r["paths"]:
            if isinstance(p, str) and p.lstrip("!").startswith("@") and p.lstrip("!")[1:] in locals_:
                val = locals_[p.lstrip("!")[1:]]
                neg = p.startswith("!")
                paths += [("!" if neg else "") + x for x in (val if isinstance(val, list) else [val])]
            else:
                paths.append(p)
        r["paths"] = paths
    if isinstance(r.get("verdict"), dict) and "seats" in r["verdict"]:
        r["verdict"] = dict(r["verdict"], seats=_resolve(r["verdict"]["seats"], locals_))
    if isinstance(r.get("override"), list):
        ovs = []
        for ov in r["override"]:
            ov = _resolve(ov, locals_)
            if isinstance(ov, dict) and "use" in ov:
                ov = dict(ov)
                for name in ov.pop("use") or []:
                    m = _resolve(name, locals_)
                    if isinstance(m, dict):
                        for k in ("verdict", "findings"):
                            if k in m and k not in ov:
                                ov[k] = m[k]
            ovs.append(ov)
        r["override"] = ovs
    return r


def _names_review(r: dict, rule_if: Cond | None, locals_: dict) -> bool:
    """Does the rule name claude/code_review anywhere: its if, an override's if, advisory, reuse or findings?"""
    conds = [rule_if] if rule_if else []
    for o in r.get("override") or []:
        if isinstance(o, dict) and "if" in o:
            try:
                conds.append(parse_condition(o["if"], locals_))
            except CondError:
                pass
    if any(_base(a.name) == "claude/code_review" for c in conds for a in c.atoms()):
        return True
    adv = [_resolve(x, locals_) for x in (r.get("advisory") or [])]
    if any(_base(str(x)) == "claude/code_review" for x in adv):
        return True
    reuse = r.get("reuse")
    if isinstance(reuse, dict) and any(_base(str(k)) == "claude/code_review" or "claude/code_review" in str(v)
                                       for k, v in reuse.items()):
        return True
    return isinstance(reuse, str) and "claude/code_review" in _fill_locals(reuse, locals_)


def _schema(doc) -> list[str]:
    """Problems that make Approvals refuse the file (the subset this lint can see)."""
    errs = []
    if not isinstance(doc, dict):
        return ["the file isn't a YAML map with version and rules"]
    for k in sorted(set(doc) - TOP_KEYS, key=str):
        errs.append(f"unknown top-level key {k!r}")
    v = doc.get("version")
    if isinstance(v, bool) or v != 1:
        errs.append("version must be the bare number 1" + (" (\"1\" in quotes is refused)" if v == "1" else ""))
    if doc.get("mode", "enforce") not in ("enforce", "observe"):
        errs.append("mode is enforce or observe")
    if doc.get("nested", "overwrite") not in ("overwrite", "inherit"):
        errs.append("nested is overwrite or inherit")
    if doc.get("run", "sequential") not in ("sequential", "parallel"):
        errs.append("run is sequential or parallel")
    rules = doc.get("rules")
    if not isinstance(rules, list):
        errs.append("rules must be a list")
        return errs
    if len(rules) > 512:
        errs.append("more than 512 rules")
    for n, rule in enumerate(rules, 1):
        if not isinstance(rule, dict):
            errs.append(f"rule {n} isn't a map")
            continue
        for k in sorted(set(rule) - RULE_KEYS, key=str):
            errs.append(f"rule {n}: unknown key {k!r}")
        if "purpose" not in rule and "use" not in rule:
            errs.append(f"rule {n}: purpose is required")
        if "paths" not in rule and "use" not in rule:
            errs.append(f"rule {n}: paths is required")
        ov = rule.get("override")
        if ov is not None and not isinstance(ov, list) and not (isinstance(ov, str) and ov.startswith("@")):
            errs.append(f"rule {n}: override must be a list")
        for m, o in enumerate(ov if isinstance(ov, list) else [], 1):
            if isinstance(o, dict):
                for k in sorted(set(o) - OVERRIDE_KEYS, key=str):
                    errs.append(f"rule {n}, override {m}: unknown key {k!r}")
                if "if" not in o:
                    errs.append(f"rule {n}, override {m}: if is required")
        if isinstance(ov, list) and len(ov) > 16:
            errs.append(f"rule {n}: more than 16 overrides")
        if rule.get("mode", "enforce") not in ("enforce", "observe"):
            errs.append(f"rule {n}: mode is enforce or observe")
    return errs


def _verdict_errs(v, where: str, partial: bool = False) -> list[str]:
    if not isinstance(v, dict):
        return [f"{where}: verdict must be a map"]
    errs = [f"{where}: unknown verdict key {k!r}" for k in sorted(set(v) - VERDICT_KEYS, key=str)]
    c = v.get("claude")
    if c is not None and c not in CLAUDE_VALUES:
        errs.append(f"{where}: claude is approves, comments or blocks")
    if not partial:
        if c is None:
            errs.append(f"{where}: verdict needs claude")
        elif c != "blocks" and "seats" not in v:
            errs.append(f"{where}: verdict needs seats unless claude is blocks")
    if c == "blocks" and "seats" in v:
        errs.append(f"{where}: seats is refused beside blocks")
    ma = v.get("max_age")
    if ma is not None and ma != "unset" and not (isinstance(ma, str) and _MAX_AGE.match(ma)):
        errs.append(f"{where}: max_age is a whole number and s, m, h or d")
    return errs


def lint_text(text: str, path: str = ".claude/approvals.yml", root: bool = True) -> list[Finding]:
    """Lint one policy file. `path` is shown in findings; `root` is True for the repository's root policy."""
    out: list[Finding] = []
    try:
        doc = yamlmini.load(text)
    except yamlmini.YAMLError as e:
        return [Finding("block", "POLICY_REFUSED", "Approvals refuses this file: it isn't valid YAML",
                        f"{e}. A policy file on the default branch that doesn't load turns every pull request "
                        "under its directory red, the fix included.", path,
                        "approvals-troubleshooting#fix-a-policy-file-that-approvals-refuses")]
    errs = _schema(doc)
    locals_ = doc.get("locals") if isinstance(doc, dict) and isinstance(doc.get("locals"), dict) else {}
    rules_raw = doc.get("rules") if isinstance(doc, dict) and isinstance(doc.get("rules"), list) else []
    rules = []
    for n, raw in enumerate(rules_raw, 1):
        if not isinstance(raw, dict):
            continue
        try:
            rules.append((n, _expand_rule(raw, locals_)))
        except ValueError as e:
            errs.append(f"rule {n}: {e}")
    for n, r in rules:
        if "verdict" in r:
            errs += _verdict_errs(r["verdict"], f"rule {n}")
        elif not any(k in r for k in ("advisory", "findings", "reuse")):
            errs.append(f"rule {n}: needs at least one of verdict, advisory, findings, reuse")
        paths = r.get("paths")
        if not isinstance(paths, list) or not paths:
            errs.append(f"rule {n}: paths must be a list, even for one pattern")
        elif not any(isinstance(p, str) and not p.startswith("!") for p in paths):
            errs.append(f"rule {n}: paths needs at least one pattern without !")
        for m, o in enumerate(r.get("override") or [], 1):
            if isinstance(o, dict) and "verdict" in o:
                errs += _verdict_errs(o["verdict"], f"rule {n}, override {m}", partial=True)
    if errs:
        out.append(Finding("block", "POLICY_REFUSED", "Approvals is likely to refuse this file",
                           "; ".join(dict.fromkeys(errs)) + ". A policy file on the default branch that Approvals "
                           "refuses turns every pull request under its directory red, the fix included.", path,
                           "approvals-troubleshooting#fix-a-policy-file-that-approvals-refuses"))
        if not rules:
            return out

    observe_all = (doc.get("mode") == "observe") or (
        rules and all(r.get("mode", doc.get("mode", "enforce")) == "observe" for _, r in rules if "verdict" in r))
    if observe_all:
        out.append(Finding("info", "OBSERVE", "This policy only observes: the check gates nothing yet",
                           "In observe mode the Claude Approvals check ends neutral, which GitHub counts as passing, "
                           "even where the check is required. Code Reviews and classifier runs that the policy asks "
                           "for are still billed. Delete `mode: observe` to enforce it.", path,
                           "approvals-setup#switch-from-observe-mode-to-enforcement"))

    verdicts: list[Verdict] = []
    names_review = []          # rules that name claude/code_review anywhere
    cond_errs = []
    for n, r in rules:
        enforced = r.get("mode", doc.get("mode", "enforce")) == "enforce"
        where = f"rule {n}" + (f" ({r['purpose'][:60]})" if isinstance(r.get("purpose"), str) else "")
        try:
            rule_if = parse_condition(r["if"], locals_) if "if" in r else None
        except CondError as e:
            cond_errs.append(f"{where}: {e}")
            rule_if = None
        if _names_review(r, rule_if, locals_):
            names_review.append((n, r, enforced))
        v = r.get("verdict")
        if not isinstance(v, dict) or v.get("claude") not in CLAUDE_VALUES:
            continue
        try:
            base_sets = _seats(v["seats"], locals_) if v.get("claude") != "blocks" else []
        except (ValueError, KeyError) as e:
            out.append(Finding("block", "POLICY_REFUSED", "Approvals is likely to refuse this file",
                               f"{where}: {e}", path, D_POLICY + "#verdict"))
            continue
        rv = Verdict(v["claude"], base_sets, where, rule_if)
        rv.enforced, rv.rule = enforced, (n, r)
        verdicts.append(rv)
        prev_conds = []
        for m, o in enumerate(r.get("override") or [], 1):
            if not isinstance(o, dict) or not isinstance(o.get("verdict"), dict):
                continue
            try:
                ocond = parse_condition(o.get("if", True), locals_)
            except CondError as e:
                cond_errs.append(f"{where}, override {m}: {e}")
                continue
            ov = o["verdict"]
            claude = ov.get("claude", v["claude"])
            if claude not in CLAUDE_VALUES:
                continue
            try:
                sets = _seats(ov["seats"], locals_) if "seats" in ov else (base_sets if claude != "blocks" else [])
            except ValueError as e:
                out.append(Finding("block", "POLICY_REFUSED", "Approvals is likely to refuse this file",
                                   f"{where}, override {m}: {e}", path, D_POLICY + "#override"))
                continue
            ovd = Verdict(claude, sets, f"{where}, override {m} (if: {o.get('if')})", _and(rule_if, ocond))
            ovd.enforced, ovd.rule = enforced, (n, r)
            ovd.lighter_than_rule = (STRICTNESS[claude] < STRICTNESS[v["claude"]] or ovd.total() < rv.total()
                                     or ovd.need() < rv.need())
            verdicts.append(ovd)
            prev_conds.append(ocond)
    if cond_errs:
        out.append(Finding("block", "POLICY_REFUSED", "Approvals is likely to refuse a condition in this file",
                           "; ".join(cond_errs), path, D_POLICY + "#if"))

    live = [x for x in verdicts if x.enforced or observe_all]
    for x in live:
        lvl_note = " (once the policy is enforced)" if observe_all else ""
        bot_cond = x.cond is not None and any(
            a.name in ("pr/authors", "pr/opened_by") and ("bot" in a.value or "everyone" in a.value)
            for a in x.cond.atoms())
        if x.claude != "blocks" and not x.sets:
            out.append(Finding("risk", "NO_PERSON", "Nobody has to approve" + (
                " pull requests that bots open" if bot_cond else "") + lvl_note,
                ("seats: 0 asks nobody. A pull request that a bot wrote can merge with no person looking at it"
                 + (", and this verdict is meant for exactly those." if bot_cond else ".")
                 + " Ask for one person who isn't an author where that matters."), x.where, D_RULES))
        elif x.claude != "blocks" and x.need() == 0:
            uses_claude = x.claude == "approves" and any(admits(p, "claude") for _, p in x.sets)
            out.append(Finding("risk", "AUTHOR_ALONE", "The author alone can meet this verdict" + lvl_note,
                               ("The author fills one seat without approving, so " +
                                ("seats: 1" if x.total() == 1 else f"a set of {x.total()}") +
                                " needs nobody else" + (", with Claude's approval filling the rest" if uses_claude
                                                        else "") +
                                ". Write seats: [{ count: 1, from: [humans, \"!pr/authors\"] }] to ask for a "
                                "person who isn't an author."), x.where, "approvals-policy#whether-a-pull-request’s-author-counts"))
        if x.claude == "approves" and not requires(x.cond, is_review_answer):
            out.append(Finding("risk", "APPROVES_UNREVIEWED", "Claude can approve with no review" + lvl_note,
                               "claude: approves starts no Code Review by itself, and nothing on the way to this "
                               "verdict waits for claude/code_review, so Claude can approve a change that nothing "
                               "has reviewed. Put the approves verdict in an override on "
                               "\"claude/code_review = pass\".", x.where,
                               "approvals-setup#let-claude-approve-when-code-review-passes"))
        if x.claude == "approves" and any(admits(p, "claude") for _, p in x.sets) and x.need() > 0:
            out.append(Finding("warn", "CLAUDE_FILLS_SEAT", "Claude's approval fills a seat here",
                               "A set that admits bots, everyone or bot:claude counts a seat as filled by Claude "
                               "before Claude approves, so fewer people than the number suggests must look.",
                               x.where, "approvals-policy#people-lists"))
        for count, people in x.sets:
            if admits(people, "member-author") and not admits(people, "author") and count <= 1:
                out.append(Finding("warn", "MEMBER_ALONE", "A listed person can meet this set on their own change",
                                   f"from: {people} doesn't leave out pr/authors, so a member's own pull request "
                                   "meets it with nobody else. Add \"!pr/authors\" if someone else should look.",
                                   x.where, "approvals-policy#whether-a-pull-request’s-author-counts"))
                break
        if x.lighter_than_rule and x.cond is not None:
            if any(a.quant == "ANY" and a.name == "pr/authors" and a.op == "=" for a in x.cond.atoms()):
                out.append(Finding("warn", "ANY_LIGHTER", "ANY pr/authors lowers what this rule asks",
                                   "With ANY, one listed author relaxes the rule for everyone else's commits. Use "
                                   "ALL in a condition that leads to a lighter verdict.", x.where, D_POLICY + "#if"))
            if any(reads_classifier(a) and not (a.op == "=" and a.value in ("error", "incomplete"))
                   for a in x.cond.atoms()):
                out.append(Finding("info", "STEERABLE", "A classifier's answer lowers what this rule asks",
                                   "A pull request's own text (title, description, diff) can steer a classifier's "
                                   "answer, Code Review's included. On paths that matter, keep a rule that asks for a "
                                   "person who isn't an author and reads no classifier.", x.where,
                                   "approvals-github-rules#classifier-answers-that-a-pull-request-can-steer"))

    # reuse that keeps seats lets earlier authors count
    for n, r in rules:
        reuse = r.get("reuse")
        keeps = isinstance(reuse, str) or (isinstance(reuse, dict) and "seats" in reuse and reuse["seats"] is not False)
        if keeps and reuse not in (False, "false"):
            try:
                sets = _seats(r["verdict"]["seats"], locals_) if isinstance(r.get("verdict"), dict) and "seats" in r["verdict"] else []
            except ValueError:
                sets = []
            if any(admits(p, "author") for _, p in sets):
                out.append(Finding("warn", "REUSE_AUTHORS", "Earlier authors can fill seats after a push",
                                   "Where reuse keeps seats, people who held the author's seat at an earlier commit "
                                   "can go on counting: two of them can fill seats: 2 with nobody approving. Leave "
                                   "authors out with \"!pr/authors\".", f"rule {n}", D_POLICY + "#reuse"))

    # findings lists that let authors close their own findings
    compares_answer = any(is_review_answer(a) and not a.name.endswith(".severity")
                          for x in verdicts if x.cond for a in x.cond.atoms())
    for n, r in rules:
        f = r.get("findings")
        if not isinstance(f, dict) or "resolution" not in f:
            continue
        res = f["resolution"]
        lists = []
        for lst in (res.values() if isinstance(res, dict) else [res]):
            if isinstance(lst, list) and lst and isinstance(lst[0], dict):   # per-severity sets: judge each one
                lists += [s.get("from") for s in lst if isinstance(s, dict)]
            else:
                lists.append(lst)
        for lst in lists:
            people = _people(lst, locals_) if lst not in (None, "nobody") else ["nobody"]
            if admits(people, "author") or admits(people, "member-author"):
                out.append(Finding("warn" if compares_answer else "info", "RESOLVE_OWN",
                                   "Authors can close findings on their own change",
                                   f"resolution {people} takes in the author. Closing a finding changes no code, so "
                                   "resolved threads can turn a failed Code Review into a pass with nothing fixed."
                                   + (" A rule here reads Code Review's answer, so that pass lowers what it asks."
                                      if compares_answer else ""), f"rule {n}", D_POLICY + "#findings"))
                break

    # automatic Code Reviews stop where no matching rule names claude/code_review
    # Automatic Code Reviews stop on files that no matching rule names claude/code_review for. A rule-level
    # `mode: observe` rule that names it is counted too: the docs don't say whether it keeps automatic reviews,
    # so this lint gives it the benefit of the doubt.
    stop_msg = ("Once a policy file is on the default branch, in observe mode too, automatic Code Reviews normally "
                "stop on pull requests whose files all lie under it, unless a rule for those files names "
                "claude/code_review.")
    cr_paths = [p for _, r, _ in names_review if "verdict" in r for p in (r.get("paths") or []) if isinstance(p, str)]
    if not names_review:
        out.append(Finding("warn", "REVIEWS_STOP", "This policy stops automatic Code Reviews",
                           stop_msg + " Add advisory: [claude/code_review] to the rule on \"**\".", path,
                           "approvals#keep-automatic-code-reviews"))
    elif root:
        full = [r for _, r, _ in names_review if isinstance(r.get("paths"), list) and "**" in r["paths"]
                and "if" not in r and "verdict" in r]
        if not full:
            out.append(Finding("warn", "REVIEWS_STOP", "Automatic Code Reviews stop outside some paths",
                               f"Only rules on {sorted(set(cr_paths))} name claude/code_review. " + stop_msg +
                               " Add advisory: [claude/code_review] to the rule on \"**\".", path,
                               "approvals#keep-automatic-code-reviews"))
        elif not any(not any(str(p).startswith("!") for p in r["paths"]) for r in full):
            excluded = min(({p[1:] for p in r["paths"] if str(p).startswith("!")} for r in full), key=len)
            missing = sorted(e for e in excluded if e not in cr_paths)
            if missing:
                out.append(Finding("warn", "REVIEWS_STOP", f"Automatic Code Reviews stop for {', '.join(missing[:4])}",
                                   "The rule on \"**\" that names claude/code_review leaves these paths out, and no rule "
                                   "on them names it. " + stop_msg, path, "approvals#keep-automatic-code-reviews"))
    else:
        bare = sorted({p for n, r in rules if "verdict" in r and n not in {m for m, _, _ in names_review}
                       for p in (r.get("paths") or []) if isinstance(p, str) and not p.startswith("!")})
        if bare:
            out.append(Finding("warn", "REVIEWS_STOP", "Automatic Code Reviews stop for files only some rules cover",
                               f"Rules on {bare[:6]} don't name claude/code_review. " + stop_msg, path,
                               "approvals#keep-automatic-code-reviews"))

    if root:
        cover = [r for _, r in rules if "verdict" in r and "if" not in r and isinstance(r.get("paths"), list)
                 and "**" in r["paths"] and (r.get("mode", doc.get("mode", "enforce")) == "enforce" or observe_all)]
        if not cover:
            out.append(Finding("warn", "UNCOVERED", "Some files may have no rule",
                               "No rule on \"**\" without an if. A changed file that no enforced rule with a verdict "
                               "covers needs nobody, and a pull request that touches only such files ends neutral, "
                               "which GitHub counts as passing.", path, D_POLICY + "#how-rules-combine-into-one-verdict"))
        # who must approve a change to this policy file itself
        target = ".claude/approvals.yml"
        needs = []
        for x in live:
            n, r = x.rule
            if "if" in r or x.claude == "blocks":
                if x.claude == "blocks" and x.cond is None:
                    needs.append((n, 99))
                continue
            if isinstance(r.get("paths"), list) and path_matches(r["paths"], target):
                needs.append((n, x.need()))
        per_rule = {}
        for n, k in needs:
            per_rule[n] = min(per_rule.get(n, 99), k)   # the lightest verdict each rule can reach
        strictest = max(per_rule.values(), default=0)
        if strictest == 0:
            out.append(Finding("warn", "POLICY_SELF", "A change to this policy file can need only its author",
                               "The policy file is a protected file, which normally takes one person with write "
                               "access, who can be the pull request's author. Anthropic's starter policies add a rule "
                               "on \"**/.claude/**\" with nested: inherit and seats: 2.", path,
                               D_POLICY + "#protected-files"))
    return out


def lint_file(path: str, shown: str | None = None, root: bool | None = None) -> list[Finding]:
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    shown = shown or path
    if root is None:
        root = shown.replace("\\", "/") in (".claude/approvals.yml", ".claude/approvals.yaml")
    return lint_text(text, shown, root)
