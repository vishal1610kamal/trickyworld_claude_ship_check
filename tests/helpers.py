"""Test helpers: a fake Env whose commands answer from a table, and temporary git repositories."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
from pathlib import Path

from shipcheck.local import Env


class FakeEnv(Env):
    """Answers `run` from a dict keyed by the command joined with spaces; falls back to real git if asked."""

    def __init__(self, answers: dict | None = None, real_git: bool = False, **kw):
        super().__init__(**kw)
        self.answers = answers or {}
        self.real_git = real_git
        self.calls = []

    def run(self, cmd, cwd=None, timeout=30):
        key = " ".join(cmd)
        self.calls.append(key)
        for k, v in self.answers.items():
            if key == k or (k.endswith("*") and key.startswith(k[:-1])):
                if isinstance(v, (dict, list)):
                    return 0, json.dumps(v), ""
                if isinstance(v, tuple):
                    return v
                return 0, v, ""
        if self.real_git and cmd and cmd[0] == "git":
            return super().run(cmd, cwd, timeout)
        return 1, "", f"no fake answer for: {key}"


def gh_api(path: str) -> str:
    return "gh api -H Accept: application/vnd.github+json " + path


def make_repo(files: dict | None = None, remote: str | None = "https://github.com/acme/app.git",
              branch: str = "feature") -> Path:
    d = Path(tempfile.mkdtemp(prefix="shipcheck-"))
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid", "GIT_CONFIG_GLOBAL": "/dev/null",
           "GIT_CONFIG_SYSTEM": "/dev/null"}

    def git(*a):
        subprocess.run(["git", *a], cwd=d, check=True, capture_output=True, env=env)

    git("init", "-q")
    git("checkout", "-q", "-b", "main")
    (d / "README.md").write_text("hello\n")
    git("add", ".")
    git("commit", "-q", "-m", "init")
    if remote:
        git("remote", "add", "origin", remote)
    if branch != "main":
        git("checkout", "-q", "-b", branch)
    for name, text in (files or {}).items():
        p = d / name
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(text, bytes):
            p.write_bytes(text)
        else:
            p.write_text(text)
    return d


GIT_ENV = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null", "PATH": os.environ.get("PATH", "")}
