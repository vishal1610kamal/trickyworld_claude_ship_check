import argparse
import contextlib
import io
import json
import unittest
from pathlib import Path

from shipcheck import __main__ as cli
from tests.helpers import GIT_ENV, FakeEnv, make_repo

FIX = Path(__file__).parent / "fixtures"


def run_main(argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = cli.main(argv)
    return code, buf.getvalue()


class TestCli(unittest.TestCase):
    def test_policy_exit_codes(self):
        code, out = run_main(["policy", str(FIX / "loose.yml")])
        self.assertEqual(code, 1)
        self.assertIn("RISK  The author alone can meet this verdict", out)
        self.assertIn("Summary:", out)
        code, out = run_main(["policy", str(FIX / "two_people.yml")])
        self.assertEqual(code, 0)

    def test_policy_json(self):
        code, out = run_main(["policy", "--json", str(FIX / "loose.yml")])
        data = json.loads(out)
        (name, findings), = data.items()
        self.assertIn("APPROVES_UNREVIEWED", [f["code"] for f in findings])
        self.assertTrue(all(f["doc"].startswith("https://code.claude.com/docs/en/") for f in findings if f["doc"]))

    def test_steward_and_missing_file(self):
        p = make_repo({".claude/skills/steward/SKILL.md": "- Run `gh pr merge --auto --squash` when ready.\n"})
        code, out = run_main(["steward", str(p / ".claude/skills/steward/SKILL.md")])
        self.assertEqual(code, 1)
        self.assertIn("merge", out)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(run_main(["steward", str(p / "nope.md")])[0], 2)

    def test_preflight_offline(self):
        repo = make_repo({".claude/skills/steward/SKILL.md": "- Regenerate the lockfile with `npm install`.\n",
                          ".claude/approvals.yml": (FIX / "loose.yml").read_text()},
                         remote="https://gitlab.com/acme/app.git")
        env = FakeEnv({"claude --version": "2.1.332 (Claude Code)", "gh --version": "gh version 2.106.0",
                       "git --version": "git version 2.53.0", "gh auth status": (0, "", "✓ Logged in to github.com")},
                      real_git=True, environ={**GIT_ENV, "PATH": "/usr/bin:/bin"}, system="Linux", proc_version="",
                      home=repo / "no-home", managed_paths=("/nonexistent.json",))
        args = argparse.Namespace(repo=str(repo), offline=True)
        sections = dict(cli.preflight(args, env))
        machine = sorted(f.code for f in sections["This machine"])
        self.assertEqual(machine, ["CLAUDE_OK", "GH_OK", "GH_SIGNED_IN", "GIT_OK", "PATH_OK", "PLATFORM"])
        checkout = sorted(f.code for f in sections["This checkout"])
        for c in ("HOST_API_READS", "STEWARD_PRESENT", "STEWARD_INSTALL", "AUTHOR_ALONE", "APPROVES_UNREVIEWED"):
            self.assertIn(c, checkout)
        self.assertNotIn("GitHub", sections)

    def test_version(self):
        with contextlib.redirect_stdout(io.StringIO()) as buf, self.assertRaises(SystemExit):
            cli.main(["--version"])
        self.assertIn("shipcheck 1.0.0", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
