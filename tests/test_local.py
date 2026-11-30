import json
import stat
import tempfile
import unittest
from pathlib import Path

from shipcheck import local
from tests.helpers import GIT_ENV, FakeEnv, make_repo


def codes(findings):
    return sorted(f.code for f in findings)


def versions(claude="2.1.332 (Claude Code)", gh="gh version 2.106.0 (2026-11-25)", git="git version 2.53.0"):
    return {"claude --version": claude, "gh --version": gh, "git --version": git}


class TestMachine(unittest.TestCase):
    def test_versions_ok(self):
        self.assertEqual(codes(local.check_versions(FakeEnv(versions()))), ["CLAUDE_OK", "GH_OK", "GIT_OK"])

    def test_this_dev_box(self):
        # Ubuntu 22.04's own packages: gh 2.4.0 and git 2.34.1
        env = FakeEnv(versions(gh="gh version 2.4.0+dfsg1 (2022-03-23 Ubuntu 2.4.0+dfsg1-2)", git="git version 2.34.1"))
        fs = local.check_versions(env)
        self.assertEqual(codes(fs), ["CLAUDE_OK", "GH_OLD", "GIT_OLD"])
        self.assertEqual(next(f for f in fs if f.code == "GH_OLD").level, "block")

    def test_claude_versions(self):
        self.assertIn("CLAUDE_OLD", codes(local.check_versions(FakeEnv(versions(claude="2.1.329 (Claude Code)")))))
        self.assertIn("CLAUDE_330", codes(local.check_versions(FakeEnv(versions(claude="2.1.330 (Claude Code)")))))
        missing = FakeEnv({"gh --version": "gh version 2.63.0", "git --version": "git version 2.38.0"})
        self.assertIn("CLAUDE_MISSING", codes(local.check_versions(missing)))

    def test_platforms(self):
        self.assertEqual(codes(local.check_platform(FakeEnv(system="Windows"))), ["NATIVE_WINDOWS"])
        self.assertEqual(codes(local.check_platform(FakeEnv(system="Linux", proc_version="Linux 6.6 microsoft-standard-WSL2"))), ["WSL"])
        self.assertEqual(codes(local.check_platform(FakeEnv(system="Darwin", proc_version=""))), ["PLATFORM"])

    def test_gh_auth(self):
        env = FakeEnv({"gh auth status": (0, "", "github.com\n  ✓ Logged in to github.com as dev\n  - Token scopes: 'gist', 'repo', 'workflow', 'admin:org'\n")})
        self.assertEqual(codes(local.check_gh_auth(env)), ["GH_BROAD_SCOPE", "GH_SIGNED_IN", "GH_WORKFLOW_SCOPE"])
        out = FakeEnv({"gh auth status": (1, "", "You are not logged into any GitHub hosts.")})
        self.assertEqual(codes(local.check_gh_auth(out)), ["GH_SIGNED_OUT"])

    def test_flags(self):
        env = FakeEnv(environ={"DISABLE_TELEMETRY": "0", "DO_NOT_TRACK": "0", "CLAUDE_CODE_DISABLE_SHIP": "1"})
        fs = local.check_flags(env, [])
        self.assertEqual(codes(fs), ["FLAGS_OFF", "SHIP_DISABLED"])   # DO_NOT_TRACK=0 leaves fetching on
        self.assertIn("DISABLE_TELEMETRY", next(f for f in fs if f.code == "FLAGS_OFF").title)
        settings = [{"scope": "user", "path": "~/.claude/settings.json", "data": {"env": {"DO_NOT_TRACK": "1"}}}]
        self.assertEqual(codes(local.check_flags(FakeEnv(environ={}), settings)), ["FLAGS_OFF"])

    def test_path(self):
        repo = Path(tempfile.mkdtemp())
        env = FakeEnv(environ={"PATH": f"/usr/bin::bin:{repo}/.venv/bin"}, system="Linux")
        self.assertEqual(codes(local.check_path(env, repo)), ["PATH_EMPTY", "PATH_IN_CHECKOUT", "PATH_RELATIVE"])
        self.assertEqual(codes(local.check_path(FakeEnv(environ={"PATH": "/usr/bin:/bin"}, system="Linux"), repo)), ["PATH_OK"])


class TestSettings(unittest.TestCase):
    def s(self, scope, data):
        return [{"scope": scope, "path": f"{scope}.json", "data": data}]

    def test_bypass_and_deny(self):
        fs = local.check_settings(self.s("user", {"permissions": {"defaultMode": "bypassPermissions",
                                                                  "deny": ["Bash(git push *)", "Read(./.env)"]}}))
        self.assertEqual(codes(fs), ["BYPASS_MODE", "DENY_BLOCKS_WATCH"])

    def test_legacy_prefix_rule(self):
        self.assertEqual(codes(local.check_settings(self.s("user", {"permissions": {"deny": ["Bash(git commit:*)"]}}))),
                         ["DENY_BLOCKS_WATCH"])

    def test_ask_rules(self):
        fs = local.check_settings(self.s("project", {"permissions": {"ask": ["Bash(git push *)", "Bash(git *)"]}}))
        self.assertEqual(codes(fs), ["ASK_HOLDS_WATCH", "ASK_MISSES_WATCH"])

    def test_hooks(self):
        hook = {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "x"}]}]}}
        self.assertEqual(codes(local.check_settings(self.s("project", hook))), ["PROJECT_HOOK"])
        self.assertEqual(codes(local.check_settings(self.s("user", hook))), ["OWN_HOOK"])
        other = {"hooks": {"PreToolUse": [{"matcher": "Edit|Write", "hooks": []}]}}
        self.assertEqual(codes(local.check_settings(self.s("project", other))), [])

    def test_skill_overrides_and_domains(self):
        fs = local.check_settings(self.s("managed", {"skillOverrides": {"ship-local": "off"}, "disableBundledSkills": True,
                                                     "sandbox": {"network": {"deniedDomains": ["gitlab.com"]}}}))
        self.assertEqual(codes(fs), ["BUNDLED_OFF", "DENIED_DOMAINS", "SKILL_OFF"])

    def test_load_settings(self):
        home = Path(tempfile.mkdtemp())
        (home / ".claude").mkdir()
        (home / ".claude" / "settings.json").write_text(json.dumps({"permissions": {"ask": ["Bash(git *)"]}}))
        repo = Path(tempfile.mkdtemp())
        (repo / ".claude").mkdir()
        (repo / ".claude" / "settings.local.json").write_text("{not json")
        got = local.load_settings(FakeEnv(home=home, managed_paths=("/nonexistent/managed.json",)), repo)
        self.assertEqual([s["scope"] for s in got], ["user", "local"])
        self.assertIn("__error__", got[1]["data"])


class TestCheckout(unittest.TestCase):
    def env(self):
        return FakeEnv(real_git=True, environ=dict(GIT_ENV))

    def test_no_hooks(self):
        repo = make_repo()
        self.assertEqual(codes(local.check_hooks(self.env(), repo)), ["NO_HOOKS"])

    def test_hook_with_secret_scanner(self):
        repo = make_repo()
        hook = repo / ".git" / "hooks" / "pre-commit"
        hook.write_text("#!/bin/sh\ngitleaks protect --staged\n")
        hook.chmod(hook.stat().st_mode | stat.S_IEXEC)
        fs = local.check_hooks(self.env(), repo)
        self.assertEqual(codes(fs), ["HOOKS_SKIPPED_SECRETS"])
        self.assertEqual(fs[0].data["scanners"], ["gitleaks"])
        self.assertIn("core.hooksPath=/dev/null", fs[0].detail)

    def test_pre_commit_framework(self):
        repo = make_repo({".pre-commit-config.yaml": "repos:\n  - repo: https://github.com/psf/black\n"})
        self.assertEqual(codes(local.check_hooks(self.env(), repo)), ["HOOKS_SKIPPED"])

    def test_custom_hooks_path(self):
        repo = make_repo({"tools/hooks/pre-push": "#!/bin/sh\ntrufflehog git file://. --since-commit HEAD\n"})
        p = repo / "tools/hooks/pre-push"
        p.chmod(p.stat().st_mode | stat.S_IEXEC)
        env = self.env()
        env.run(["git", "config", "core.hooksPath", "tools/hooks"], cwd=str(repo))
        fs = local.check_hooks(env, repo)
        self.assertEqual(codes(fs), ["HOOKS_SKIPPED_SECRETS"])

    def test_remotes(self):
        cases = {"https://github.com/acme/app.git": "GITHUB", "https://gitlab.com/acme/app.git": "HOST_API_READS",
                 "git@gitlab.com:acme/app.git": "HOST_SSH", "https://dev.azure.com/acme/p/_git/app": "HOST_API_READS",
                 "https://git.example.com/acme/app.git": "OTHER_HOST"}
        for url, code in cases.items():
            with self.subTest(url=url):
                repo = make_repo(remote=url)
                env = self.env()
                info = local.remote_info(env, repo)
                self.assertEqual(codes(local.check_remote(env, repo, info)), [code])
        repo = make_repo(remote="git@github.com:acme/app.git")
        info = local.remote_info(self.env(), repo)
        self.assertEqual((info["host"], info["slug"], info["branch"]), ("github.com", "acme/app", "feature"))
        self.assertEqual(codes(local.check_remote(self.env(), make_repo(remote=None), {"url": None, "host": None,
                                                                                     "scheme": None, "remote": None})), ["NO_REMOTE"])

    def test_pending_secrets(self):
        key = "AKIA" + "Q" * 16                      # built here so no key-shaped literal sits in the source
        token = "gh" + "p_" + "x7" * 18
        repo = make_repo({"config.py": f"AWS = '{key}'\n", ".env.production": "A=1\n"})
        (repo / "README.md").write_text(f"hello\ntoken: {token}\n")
        fs = local.check_pending(self.env(), repo)
        self.assertEqual(codes(fs), ["SECRET_CONTENT", "SECRET_NAMES"])
        hit = next(f for f in fs if f.code == "SECRET_CONTENT")
        self.assertEqual(len(hit.data["hits"]), 2)
        self.assertNotIn(key, hit.detail)
        self.assertNotIn(token, hit.detail)
        self.assertTrue(any(h.startswith("README.md:2 GitHub token") for h in hit.data["hits"]))

    def test_pending_clean(self):
        self.assertEqual(codes(local.check_pending(self.env(), make_repo({"src/a.py": "print(1)\n"}))), ["PENDING_CLEAN"])

    def test_branches(self):
        env = self.env()
        repo = make_repo(branch="main")
        env.run(["git", "update-ref", "refs/remotes/origin/main", "HEAD"], cwd=str(repo))
        env.run(["git", "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main"], cwd=str(repo))
        self.assertEqual(codes(local.check_branch(env, repo, local.remote_info(env, repo))), ["ON_DEFAULT"])
        env.run(["git", "checkout", "-q", "--detach"], cwd=str(repo))
        self.assertEqual(codes(local.check_branch(env, repo, local.remote_info(env, repo))), ["DETACHED"])

    def test_policy_files(self):
        repo = make_repo({".claude/approvals.yml": "version: 1\n", "svc/.claude/approvals.yaml": "version: 1\n",
                          "node_modules/x/.claude/approvals.yml": "version: 1\n"})
        found = [p.relative_to(repo).as_posix() for p in local.policy_files(repo)]
        self.assertEqual(found, [".claude/approvals.yml", "svc/.claude/approvals.yaml"])


class TestRuleMatching(unittest.TestCase):
    def test_forms(self):
        m = local._rule_matches
        self.assertTrue(m("Bash", "git push"))
        self.assertTrue(m("Bash(git push *)", "git push origin main"))
        self.assertFalse(m("Bash(git push *)", local.WATCH_PUSH))
        self.assertTrue(m("Bash(git *)", local.WATCH_PUSH))
        self.assertTrue(m("Bash(git push:*)", "git push origin main"))
        self.assertFalse(m("Read(./.env)", "git push"))


if __name__ == "__main__":
    unittest.main()
