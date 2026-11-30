import os
import unittest
from pathlib import Path

from shipcheck.yamlmini import YAMLError, load

STARTER = '''# .claude/approvals.yml
version: 1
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


class TestYaml(unittest.TestCase):
    def test_starter_policy(self):
        d = load(STARTER)
        self.assertEqual(d["version"], 1)
        self.assertEqual(d["mode"], "observe")
        self.assertEqual(d["rules"][0]["paths"], ["**"])
        self.assertEqual(d["rules"][0]["verdict"], {"claude": "comments", "seats": 2})
        self.assertEqual(d["rules"][0]["override"][0]["if"], "claude/code_review = pass")
        self.assertEqual(d["rules"][0]["override"][0]["verdict"], {"claude": "approves", "seats": 1})
        self.assertEqual(d["rules"][1]["nested"], "inherit")

    def test_block_styles_and_sets(self):
        d = load('version: 1\nrules:\n  - purpose: x\n    paths:\n      - "**"\n      - "!docs/**"\n'
                 '    verdict:\n      claude: comments\n      seats: [{ count: 1, from: [humans, "!pr/authors"] }]\n')
        r = d["rules"][0]
        self.assertEqual(r["paths"], ["**", "!docs/**"])
        self.assertEqual(r["verdict"]["seats"], [{"count": 1, "from": ["humans", "!pr/authors"]}])

    def test_sequence_at_key_indent(self):
        self.assertEqual(load("a:\n- 1\n- two\nb: 3\n"), {"a": [1, "two"], "b": 3})

    def test_multiline_flow(self):
        d = load('x: [\n  "a",  # one\n  "b"\n]\ny: {\n  k: v,\n  n: 2 }\n')
        self.assertEqual(d, {"x": ["a", "b"], "y": {"k": "v", "n": 2}})

    def test_quotes_and_comments(self):
        d = load("a: 'it''s # not a comment'  # a comment\nb: \"tab\\there\"\nc: plain # c\n")
        self.assertEqual(d, {"a": "it's # not a comment", "b": "tab\there", "c": "plain"})

    def test_multiline_plain_and_quoted_purpose(self):
        d = load('rules:\n  - purpose:\n      "Claude approves when a requested review passes. GitHub\'s rule\n      gates merges."\n'
                 '    paths: [\'**\']\n')
        self.assertEqual(d["rules"][0]["purpose"], "Claude approves when a requested review passes. GitHub's rule gates merges.")
        self.assertEqual(load("a: one\n  two\nb: 1\n"), {"a": "one two", "b": 1})

    def test_block_scalars(self):
        self.assertEqual(load("a: |\n  line one\n  line two\nb: 1\n"), {"a": "line one\nline two\n", "b": 1})
        self.assertEqual(load("a: >-\n  folded\n  text\n"), {"a": "folded text"})

    def test_scalars(self):
        self.assertEqual(load("a: true\nb: false\nc: ~\nd: 12\ne: -3\nf: 1.5\ng: on\nh: 24h\n"),
                         {"a": True, "b": False, "c": None, "d": 12, "e": -3, "f": 1.5, "g": "on", "h": "24h"})

    def test_document_marker(self):
        self.assertEqual(load("---\na: 1\n"), {"a": 1})

    def test_refusals(self):
        for text, word in [("a: 1\na: 2\n", "twice"), ("a: &x 1\n", "anchor"), ("a: *x\n", "alias"),
                           ("paths: [!docs/**]\n", "tag"), ("a: !!str 1\n", "tag"), ("a: 1\n---\nb: 2\n", "one YAML"),
                           ("a:\n\tb: 1\n", "tabs"), ("a: [1, 2\n", "isn't closed"), ("x: {a: 1, a: 2}\n", "twice"),
                           ('a: "open\n', "isn't closed")]:
            with self.subTest(text=text):
                with self.assertRaises(YAMLError) as cm:
                    load(text)
                self.assertIn(word, str(cm.exception))

    def test_same_as_pyyaml(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML not installed")
        fixtures = Path(__file__).parent / "fixtures"
        files = sorted(fixtures.glob("*.yml"))
        corpus = os.environ.get("SHIPCHECK_CORPUS")
        if corpus:
            files += sorted(Path(corpus).iterdir())
        self.assertTrue(files)
        for f in files:
            text = f.read_text()
            with self.subTest(file=f.name):
                ref = yaml.safe_load(text)
                ref = _norm(ref)
                self.assertEqual(load(text), ref)


def _norm(v):
    if isinstance(v, dict):
        return {("on" if k is True else k): _norm(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_norm(x) for x in v]
    return v


if __name__ == "__main__":
    unittest.main()
