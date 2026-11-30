import base64
import json
import unittest

from shipcheck import survey
from tests.helpers import FakeEnv, gh_api

LOOSE = 'version: 1\nrules:\n  - purpose: "x"\n    paths: ["**"]\n    verdict: { claude: approves, seats: 1 }\n'
OBSERVED = "mode: observe\n" + LOOSE.replace("approves", "comments").replace("seats: 1", "seats: 2")


def search_key(q, page=1):
    return f"gh api -X GET search/code -f q={q} -f per_page=100 -f page={page}"


def item(repo, path, n):
    return {"repository": {"full_name": repo, "default_branch": "main"}, "path": path,
            "url": f"https://api.github.com/repositories/{n}/contents/{path}?ref=deadbeef"}


def content(text):
    return {"content": base64.b64encode(text.encode()).decode()}


class TestSurvey(unittest.TestCase):
    def test_counts(self):
        a = {
            search_key(survey.APPROVAL_QUERIES[0]): {"total_count": 3, "items": [
                item("a/one", ".claude/approvals.yml", 1), item("b/two", ".claude/approvals.yml", 2),
                item("c/three", "svc/.claude/approvals.yml", 3)]},
            search_key(survey.APPROVAL_QUERIES[1]): {"total_count": 1, "items": [
                item("d/four", ".claude/skills/x/approvals.yaml", 4)]},
            search_key(survey.APPROVAL_QUERIES[2]): {"total_count": 1, "items": [
                item("a/one", ".claude/approvals.yml", 1)]},
            search_key(survey.STEWARD_QUERY): {"total_count": 2, "items": [
                item("e/five", ".claude/skills/steward/SKILL.md", 5),
                item("f/six", ".claude/skills/steward/SKILL.md", 6)]},
            gh_api("repositories/1/contents/.claude/approvals.yml?ref=deadbeef"): content(LOOSE),
            gh_api("repositories/2/contents/.claude/approvals.yml?ref=deadbeef"): content(OBSERVED),
            gh_api("repositories/3/contents/svc/.claude/approvals.yml?ref=deadbeef"): content(LOOSE),
            gh_api("repositories/4/contents/.claude/skills/x/approvals.yaml?ref=deadbeef"): content("approve: []\n"),
            gh_api("repositories/5/contents/.claude/skills/steward/SKILL.md?ref=deadbeef"):
                content("- Turn on auto-merge when ready.\n- Run `make test`.\n"),
            gh_api("repositories/6/contents/.claude/skills/steward/SKILL.md?ref=deadbeef"): content("- Never merge.\n"),
            gh_api("repos/a/one"): {"default_branch": "main"},
            gh_api("repos/b/two"): {"default_branch": "trunk"},
            gh_api("repos/a/one/rules/branches/main"): [{"type": "required_status_checks", "parameters": {
                "required_status_checks": [{"context": "Claude Approvals", "integration_id": 1236702}]}}],
            gh_api("repos/a/one/branches/main"): {"protected": False},
            gh_api("repos/b/two/rules/branches/trunk"): [],
            gh_api("repos/b/two/branches/trunk"): {"protected": False},
        }
        r = survey.run(FakeEnv(a), names=True, pause=0, log=lambda m: None)
        self.assertEqual(r["approvals_files"], {"root": 2, "directory": 1, "not-a-policy-path": 1})
        self.assertEqual(r["root_policies"], 2)
        self.assertEqual(r["root_policy_modes"], {"enforce": 1, "observe": 1})
        self.assertEqual(r["root_policy_findings"]["AUTHOR_ALONE"], 1)
        self.assertEqual(r["claude_approvals_check_on_default_branch"],
                         {"enforce: required, Claude app source": 1, "observe: not required": 1})
        self.assertEqual(r["steward_files"], 2)
        self.assertEqual(r["steward_lines"]["STEWARD_MERGE"], 1)
        self.assertEqual(r["steward_lines"]["STEWARD_RUNS"], 1)
        self.assertIn("a/one", r["per_repo"])
        json.dumps(r)

    def test_without_names(self):
        a = {search_key(q): {"total_count": 0, "items": []} for q in survey.APPROVAL_QUERIES + [survey.STEWARD_QUERY]}
        r = survey.run(FakeEnv(a), pause=0, log=lambda m: None)
        self.assertNotIn("per_repo", r)
        self.assertEqual(r["root_policies"], 0)

    def test_search_error(self):
        with self.assertRaises(RuntimeError):
            survey.search(FakeEnv({}), "x", 0)


if __name__ == "__main__":
    unittest.main()
