import unittest
from pathlib import Path

from shipcheck import policy
from shipcheck.policy import CondError, glob_re, parse_condition, path_matches

FIX = Path(__file__).parent / "fixtures"

# Anthropic's documented starter policies (code.claude.com/docs/en/approvals-setup), used as test vectors.
STARTER_APPROVE = '''version: 1
mode: observe
rules:
  - purpose: "A change takes two people. When Claude's review passes, one is enough and Claude approves."
    paths: ["**"]
    verdict: { claude: comments, seats: 2 }
    override:
      - { if: "claude/code_review = pass", verdict: { claude: approves, seats: 1 } }
  - purpose: "A change to the review rules takes two people."
    paths: ["**/.claude/**"]
    nested: inherit
    verdict: { claude: comments, seats: 2 }
'''
STARTER_TWO = STARTER_APPROVE.replace(
    '    override:\n      - { if: "claude/code_review = pass", verdict: { claude: approves, seats: 1 } }\n',
    "    advisory: [claude/code_review]\n")


def codes(text, root=True):
    return sorted(f.code for f in policy.lint_text(text, root=root))


def fixture_codes(name, root=True):
    return sorted(f.code for f in policy.lint_file(str(FIX / name), root=root))


class TestStarters(unittest.TestCase):
    def test_let_claude_approve(self):
        # The docs: "a pull request that passes Claude's review usually needs only its author".
        fs = policy.lint_text(STARTER_APPROVE)
        self.assertEqual(sorted(f.code for f in fs), ["AUTHOR_ALONE", "OBSERVE", "STEERABLE"])
        alone = next(f for f in fs if f.code == "AUTHOR_ALONE")
        self.assertIn("override 1", alone.where)
        self.assertIn("once the policy is enforced", alone.title)

    def test_two_people(self):
        self.assertEqual(codes(STARTER_TWO), ["OBSERVE"])
        self.assertEqual(codes(STARTER_TWO.replace("mode: observe\n", "")), [])

    def test_non_author_rule(self):
        text = ('version: 1\nrules:\n  - purpose: "One person who isn\'t an author."\n    paths: ["**"]\n'
                '    nested: inherit\n    verdict:\n      claude: comments\n'
                '      seats: [{ count: 1, from: [humans, "!pr/authors"] }]\n    advisory: [claude/code_review]\n')
        self.assertEqual(codes(text), [])


class TestFixtures(unittest.TestCase):
    def test_two_people_is_clean(self):
        self.assertEqual(fixture_codes("two_people.yml"), [])

    def test_loose(self):
        fs = policy.lint_file(str(FIX / "loose.yml"), root=True)
        self.assertEqual(sorted(f.code for f in fs),
                         ["APPROVES_UNREVIEWED", "AUTHOR_ALONE", "NO_PERSON", "POLICY_SELF", "REVIEWS_STOP"])
        nobody = next(f for f in fs if f.code == "NO_PERSON")
        self.assertIn("bots", nobody.title)

    def test_locals_and_use(self):
        fs = policy.lint_file(str(FIX / "locals.yml"), root=True)
        got = sorted(f.code for f in fs)
        self.assertEqual(got, ["REVIEWS_STOP", "STEERABLE"])
        stop = next(f for f in fs if f.code == "REVIEWS_STOP")
        self.assertIn("services/billing/**", stop.title)

    def test_bots(self):
        got = fixture_codes("bots.yml")
        for c in ("AUTHOR_ALONE", "ANY_LIGHTER", "STEERABLE", "REUSE_AUTHORS", "RESOLVE_OWN", "MEMBER_ALONE",
                  "POLICY_SELF"):
            self.assertIn(c, got)
        self.assertNotIn("APPROVES_UNREVIEWED", got)
        fs = policy.lint_file(str(FIX / "bots.yml"), root=True)
        claude_fill = [f for f in fs if f.code == "AUTHOR_ALONE" and "Claude's approval" in f.detail]
        self.assertTrue(claude_fill, "seats of 2 from everyone: the author plus Claude's approval")
        self.assertEqual(next(f for f in fs if f.code == "RESOLVE_OWN").level, "warn")

    def test_directory_policy(self):
        self.assertEqual(fixture_codes("directory.yml", root=False), [])


class TestFindings(unittest.TestCase):
    def test_zero_seats_bot_wording(self):
        t = ('version: 1\nrules:\n  - purpose: "x"\n    paths: ["**"]\n    verdict: { claude: comments, seats: 2 }\n'
             '    advisory: [claude/code_review]\n    override:\n'
             '      - { if: "pr/opened_by = bot:dependabot AND claude/code_review = pass", verdict: { claude: approves, seats: 0 } }\n')
        fs = policy.lint_text(t)
        f = next(f for f in fs if f.code == "NO_PERSON")
        self.assertIn("bots open", f.title)
        self.assertNotIn("APPROVES_UNREVIEWED", [x.code for x in fs])

    def test_or_with_a_fact_is_not_a_review_gate(self):
        t = ('version: 1\nrules:\n  - purpose: "x"\n    paths: ["**"]\n    verdict: { claude: comments, seats: 2 }\n'
             '    override:\n      - { if: "claude/code_review = pass OR pr/diff_lines < 5", verdict: { claude: approves, seats: 2 } }\n')
        self.assertIn("APPROVES_UNREVIEWED", codes(t))

    def test_error_answer_is_not_a_review(self):
        t = ('version: 1\nrules:\n  - purpose: "x"\n    paths: ["**"]\n    verdict: { claude: comments, seats: 2 }\n'
             '    override:\n      - { if: "claude/code_review = error", verdict: { claude: approves, seats: 2 } }\n')
        self.assertIn("APPROVES_UNREVIEWED", codes(t))

    def test_claude_fills_a_seat(self):
        t = ('version: 1\nrules:\n  - purpose: "x"\n    paths: ["**"]\n    verdict: { claude: comments, seats: 3 }\n'
             '    advisory: [claude/code_review]\n    override:\n'
             '      - { if: "claude/code_review = pass", verdict: { claude: approves, seats: [{ count: 3, from: everyone }] } }\n')
        self.assertIn("CLAUDE_FILLS_SEAT", codes(t))

    def test_uncovered(self):
        t = ('version: 1\nrules:\n  - purpose: "docs"\n    paths: ["docs/**"]\n    verdict: { claude: comments, seats: 2 }\n'
             '    advisory: [claude/code_review]\n')
        self.assertIn("UNCOVERED", codes(t))
        self.assertNotIn("UNCOVERED", codes(t, root=False))

    def test_observe_rule_is_not_coverage(self):
        t = ('version: 1\nrules:\n  - purpose: "all"\n    paths: ["**"]\n    mode: observe\n'
             '    verdict: { claude: comments, seats: 2 }\n    advisory: [claude/code_review]\n')
        # every rule with a verdict observes, so the whole file observes
        self.assertEqual(codes(t), ["OBSERVE"])
        t += ('  - purpose: "docs"\n    paths: ["docs/**"]\n    verdict: { claude: comments, seats: 2 }\n'
              '    advisory: [claude/code_review]\n')
        self.assertIn("UNCOVERED", codes(t))

    def test_policy_self_ok_with_claude_dir_rule(self):
        t = STARTER_APPROVE.replace("mode: observe\n", "")
        self.assertNotIn("POLICY_SELF", codes(t))
        self.assertIn("POLICY_SELF", codes(t.split('  - purpose: "A change to the review rules')[0]))

    def test_resolve_nobody_is_fine(self):
        t = ('version: 1\nrules:\n  - purpose: "x"\n    paths: ["**"]\n    verdict: { claude: comments, seats: 2 }\n'
             '    findings: { resolution: nobody }\n    advisory: [claude/code_review]\n')
        self.assertEqual(codes(t), [])

    def test_resolution_sets_with_authors(self):
        t = ('version: 1\nrules:\n  - purpose: "x"\n    paths: ["**"]\n    verdict: { claude: comments, seats: 2 }\n'
             '    advisory: [claude/code_review]\n    findings:\n      resolution:\n        claude/code_review:\n'
             '          - { if: "finding/severity >= high", from: [acme/leads, "!pr/authors"] }\n'
             '          - { from: humans }\n')
        self.assertIn("RESOLVE_OWN", codes(t))
        self.assertEqual(next(f for f in policy.lint_text(t) if f.code == "RESOLVE_OWN").level, "info")


class TestRefusals(unittest.TestCase):
    def refused(self, text):
        fs = policy.lint_text(text)
        hit = [f for f in fs if f.code == "POLICY_REFUSED"]
        self.assertTrue(hit, [f.code for f in fs])
        self.assertEqual(hit[0].level, "block")
        return hit[0].detail

    def test_quoted_version(self):
        self.assertIn('"1"', self.refused('version: "1"\nrules: []\n'))

    def test_unknown_keys(self):
        self.assertIn("unknown top-level key 'approve'", self.refused("version: 1\nrules: []\napprove: {}\n"))
        self.assertIn("unknown key 'path'", self.refused('version: 1\nrules:\n  - purpose: x\n    path: ["**"]\n'
                                                          '    verdict: { claude: comments, seats: 1 }\n'))

    def test_seats_beside_blocks_and_range(self):
        self.assertIn("seats is refused beside blocks", self.refused(
            'version: 1\nrules:\n  - purpose: x\n    paths: ["**"]\n    verdict: { claude: blocks, seats: 1 }\n'))
        self.assertIn("0 to 16", self.refused(
            'version: 1\nrules:\n  - purpose: x\n    paths: ["**"]\n    verdict: { claude: comments, seats: 17 }\n'))

    def test_paths_must_be_a_list(self):
        self.assertIn("paths must be a list", self.refused(
            'version: 1\nrules:\n  - purpose: x\n    paths: "**"\n    verdict: { claude: comments, seats: 1 }\n'))

    def test_other_tools_format(self):
        detail = self.refused("version: 1\nmode: observe-only\napprove:\n  max_changed_lines: 30\n")
        self.assertIn("mode is enforce or observe", detail)

    def test_yaml_errors(self):
        self.assertIn("tag", self.refused('version: 1\nrules:\n  - purpose: x\n    paths: ["**", !docs/**]\n'))

    def test_mixed_and_or(self):
        self.assertIn("parentheses", self.refused(
            'version: 1\nrules:\n  - purpose: x\n    paths: ["**"]\n    if: "pr/diff_lines < 5 AND pr/files_changed < 2 OR pr/base = \'x\'"\n'
            '    verdict: { claude: comments, seats: 1 }\n'))


class TestConditions(unittest.TestCase):
    def test_atoms(self):
        c = parse_condition("ALL pr/authors = [bot:dependabot, 'ana-acme'] AND claude/code_review(level=deep) = pass")
        a, b = list(c.atoms())
        self.assertEqual((a.quant, a.name, a.op), ("ALL", "pr/authors", "="))
        self.assertEqual((b.name, b.value), ("claude/code_review(level=deep)", "pass"))
        self.assertTrue(policy.is_review_answer(b))

    def test_grouping(self):
        c = parse_condition("(pr/diff_lines <= 20 OR pr/files_changed = 1) AND repo/risk.tier <= low")
        self.assertEqual(c.kind, "and")
        self.assertEqual(c.children[0].kind, "or")

    def test_quotes_with_spaces_and_operators(self):
        c = parse_condition("pr/base = 'release/** AND x'")
        self.assertEqual(c.kind, "atom")
        self.assertEqual(c.value, "release/** AND x")

    def test_locals(self):
        c = parse_condition("@passed AND pr/diff_lines <= @n", {"passed": "claude/code_review = pass", "n": 40})
        self.assertEqual([a.value for a in c.atoms()], ["pass", "40"])
        with self.assertRaises(CondError):
            parse_condition("@missing")

    def test_bools_and_errors(self):
        self.assertTrue(parse_condition(True).const)
        for bad in ("pr/diff_lines", "(pr/diff_lines < 3", "pr/x = 1 AND"):
            with self.assertRaises(CondError):
                parse_condition(bad)

    def test_requires(self):
        rq = lambda s: policy.requires(parse_condition(s), policy.is_review_answer)
        self.assertTrue(rq("claude/code_review = pass AND pr/diff_lines < 9"))
        self.assertFalse(rq("claude/code_review = pass OR pr/diff_lines < 9"))
        self.assertTrue(rq("claude/code_review.severity <= minimal"))
        self.assertFalse(rq("claude/code_review = incomplete"))


class TestPaths(unittest.TestCase):
    def test_globs(self):
        m = lambda p, s: bool(glob_re(p).match(s))
        self.assertTrue(m("**", "a/b/.claude/x.yml"))
        self.assertTrue(m("**/.claude/**", ".claude/approvals.yml"))
        self.assertTrue(m("**/.claude/**", "svc/.claude/approvals.yml"))
        self.assertTrue(m("infra/**", "infra"))
        self.assertFalse(m("infra", "infra/main.tf"))
        self.assertTrue(m("*.md", "README.md"))
        self.assertFalse(m("*.md", "docs/README.md"))
        self.assertTrue(m("**/*.{ts,tsx}", "src/a/b.tsx"))
        self.assertTrue(m("file?.[ch]", "file1.c"))

    def test_excludes(self):
        self.assertTrue(path_matches(["**", "!docs/**"], "src/x.py"))
        self.assertFalse(path_matches(["**", "!docs/**"], "docs/a.md"))


if __name__ == "__main__":
    unittest.main()
