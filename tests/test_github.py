import base64
import unittest

from shipcheck import github
from tests.helpers import FakeEnv, gh_api

ENFORCED = '''version: 1
rules:
  - purpose: "Two people; one once Claude's review passes."
    paths: ["**"]
    verdict: { claude: comments, seats: 2 }
    override:
      - { if: "claude/code_review = pass", verdict: { claude: approves, seats: 1 } }
  - purpose: "Review rules take two people."
    paths: ["**/.claude/**"]
    nested: inherit
    verdict: { claude: comments, seats: 2 }
'''


def b64file(text, sha="abc"):
    return {"type": "file", "content": base64.b64encode(text.encode()).decode(), "sha": sha}


def answers(**over):
    a = {
        gh_api("repos/acme/app"): {"default_branch": "main", "visibility": "private", "private": True},
        gh_api("user"): {"login": "dev"},
        gh_api("repos/acme/app/pulls?state=open&head=acme%3Afeature"): [
            {"number": 7, "user": {"login": "dev"}, "auto_merge": None, "labels": [], "base": {"ref": "main"}}],
        gh_api("repos/acme/app/rules/branches/main"): [
            {"type": "pull_request", "parameters": {"required_approving_review_count": 1,
                                                    "dismiss_stale_reviews_on_push": True,
                                                    "require_last_push_approval": False}},
            {"type": "required_status_checks", "parameters": {"required_status_checks": [
                {"context": "Claude Approvals", "integration_id": 1236702}]}}],
        gh_api("repos/acme/app/branches/main"): {"protected": False},
        gh_api("repos/acme/app/branches/main/protection"): (1, "", "HTTP 404"),
        gh_api("repos/acme/app/contents/.claude/approvals.yml?ref=main"): (1, "", "HTTP 404"),
        gh_api("repos/acme/app/contents/.claude/approvals.yaml?ref=main"): (1, "", "HTTP 404"),
        gh_api("repos/acme/app/rules/branches/feature"): [],
        "gh api --paginate -H Accept: application/vnd.github+json repos/acme/app/collaborators?permission=push&per_page=100":
            "[{\"login\":\"dev\"},{\"login\":\"a\"}][{\"login\":\"b\"}]",
        gh_api("repos/acme/app/contents/.claude/skills/steward/SKILL.md?ref=main"): (1, "", "HTTP 404"),
    }
    a.update(over)
    return a


def run(env, branch="feature", **kw):
    return github.check(env, "acme/app", branch, kw.get("st"), kw.get("st_sha"), kw.get("pol"))


def codes(fs):
    return sorted(f.code for f in fs)


class TestGitHub(unittest.TestCase):
    def test_baseline(self):
        fs = run(FakeEnv(answers()))
        self.assertEqual(codes(fs), ["REQUIRED_REVIEWS", "WHO_CAN_PUSH"])
        self.assertIn("3 accounts", next(f for f in fs if f.code == "WHO_CAN_PUSH").title)  # two pages joined

    def test_auto_merge_and_not_yours(self):
        pr = [{"number": 7, "user": {"login": "someone"}, "auto_merge": {"merge_method": "squash"},
               "labels": [{"name": "claude-pr-steward-watching"}], "base": {"ref": "main"}}]
        fs = run(FakeEnv(answers(**{gh_api("repos/acme/app/pulls?state=open&head=acme%3Afeature"): pr})))
        for c in ("AUTO_MERGE_ON", "NOT_YOUR_PR", "PR_STEWARD_ON"):
            self.assertIn(c, codes(fs))
        self.assertIn("gh pr merge --disable-auto 7", next(f for f in fs if f.code == "AUTO_MERGE_ON").detail)

    def test_no_rules(self):
        fs = run(FakeEnv(answers(**{gh_api("repos/acme/app/rules/branches/main"): []})))
        self.assertIn("NO_BRANCH_RULES", codes(fs))

    def test_zero_reviews_and_stale(self):
        rules = [{"type": "pull_request", "parameters": {"required_approving_review_count": 0}}]
        self.assertIn("NO_REQUIRED_REVIEWS", codes(run(FakeEnv(answers(**{gh_api("repos/acme/app/rules/branches/main"): rules})))))
        rules = [{"type": "pull_request", "parameters": {"required_approving_review_count": 2}}]
        self.assertIn("STALE_APPROVALS", codes(run(FakeEnv(answers(**{gh_api("repos/acme/app/rules/branches/main"): rules})))))

    def test_classic_protection(self):
        prot = {"required_pull_request_reviews": {"required_approving_review_count": 1, "dismiss_stale_reviews": False}}
        a = answers(**{gh_api("repos/acme/app/rules/branches/main"): [],
                       gh_api("repos/acme/app/branches/main"): {"protected": True, "protection": {"enabled": True}},
                       gh_api("repos/acme/app/branches/main/protection"): prot})
        self.assertEqual(codes(run(FakeEnv(a))), ["REQUIRED_REVIEWS", "STALE_APPROVALS", "WHO_CAN_PUSH"])

    def test_policy_required_from_claude_app(self):
        a = answers(**{gh_api("repos/acme/app/contents/.claude/approvals.yml?ref=main"): b64file(ENFORCED)})
        fs = run(FakeEnv(a))
        got = codes(fs)
        self.assertIn("APPROVALS_REQUIRED", got)
        self.assertIn("AUTHOR_ALONE", got)            # the default branch's policy is linted
        self.assertIn("CLAUDE_IS_THE_APPROVAL", got)  # one required approval, and Claude may approve

    def test_policy_not_required_or_any_source(self):
        rules = [{"type": "pull_request", "parameters": {"required_approving_review_count": 2,
                                                         "dismiss_stale_reviews_on_push": True}}]
        a = answers(**{gh_api("repos/acme/app/contents/.claude/approvals.yml?ref=main"): b64file(ENFORCED),
                       gh_api("repos/acme/app/rules/branches/main"): rules})
        self.assertIn("APPROVALS_NOT_REQUIRED", codes(run(FakeEnv(a))))
        rules.append({"type": "required_status_checks", "parameters": {"required_status_checks": [
            {"context": "Claude Approvals", "integration_id": None}]}})
        self.assertIn("APPROVALS_ANY_SOURCE", codes(run(FakeEnv(a))))

    def test_observe_policy_needs_no_required_check(self):
        a = answers(**{gh_api("repos/acme/app/contents/.claude/approvals.yml?ref=main"):
                       b64file("mode: observe\n" + ENFORCED),
                       gh_api("repos/acme/app/rules/branches/main"): [
                           {"type": "pull_request", "parameters": {"required_approving_review_count": 2,
                                                                   "dismiss_stale_reviews_on_push": True}}]})
        got = codes(run(FakeEnv(a), pol="local differs"))
        self.assertIn("OBSERVE", got)
        self.assertIn("POLICY_DIFFERS", got)
        self.assertNotIn("APPROVALS_NOT_REQUIRED", got)

    def test_steward_files(self):
        base = "- Turn on auto-merge when the PR is ready.\n"
        a = answers(**{gh_api("repos/acme/app/contents/.claude/skills/steward/SKILL.md?ref=main"): b64file(base, "s1")})
        got = codes(run(FakeEnv(a)))
        self.assertIn("STEWARD_ON_BASE", got)
        self.assertIn("STEWARD_MERGE", got)
        got = codes(run(FakeEnv(a), st="- other\n", st_sha="s2"))
        self.assertIn("STEWARD_DIFFERS", got)
        self.assertNotIn("STEWARD_DIFFERS", codes(run(FakeEnv(a), st=base, st_sha="s1")))

    def test_on_default_branch(self):
        a = answers(**{gh_api("repos/acme/app/pulls?state=open&head=acme%3Amain"): []})
        self.assertIn("ON_DEFAULT", codes(run(FakeEnv(a), branch="main")))

    def test_unreadable_repo(self):
        fs = run(FakeEnv({gh_api("repos/acme/app"): (1, "", "HTTP 404: Not Found")}))
        self.assertEqual(codes(fs), ["GH_REPO_UNREADABLE"])

    def test_required_checks_merge_sources(self):
        rules = [{"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "ci"}]}}]
        branch = {"protection": {"enabled": True, "required_status_checks": {
            "enforcement_level": "everyone", "checks": [{"context": "Claude Approvals", "app_id": 1236702}],
            "contexts": ["Claude Approvals", "lint"]}}}
        got = github.required_checks(rules, branch)
        self.assertEqual([c["context"] for c in got], ["ci", "Claude Approvals", "lint"])
        off = {"protection": {"enabled": False, "required_status_checks": {"enforcement_level": "off", "checks": [],
                                                                             "contexts": []}}}
        self.assertEqual(github.required_checks([], off), [])


if __name__ == "__main__":
    unittest.main()
