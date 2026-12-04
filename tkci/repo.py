"""Read-only view of a repository at one commit, for an agent's tools.

The checkout is fetched once (depth 1, the exact failing SHA) and every tool call is
confined to it: paths are resolved and must stay inside the root, files are opened
read-only, output is capped. The agent never gets a shell, a token or the network.
"""
from __future__ import annotations

import fnmatch
import os
import re
import shutil
import subprocess
from pathlib import Path

MAX_READ = 12000
MAX_HITS = 60


def checkout(owner: str, name: str, sha: str, base: str) -> Path:
    root = Path(base) / f"{owner}__{name}__{sha[:12]}"
    if (root / ".done").exists():
        return root
    shutil.rmtree(root, ignore_errors=True)
    root.mkdir(parents=True)
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    run = lambda *a: subprocess.run(["git", "-C", str(root), *a], check=True, env=env,  # noqa: E731
                                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=600)
    run("init", "-q")
    run("remote", "add", "origin", f"https://github.com/{owner}/{name}.git")
    run("-c", "protocol.version=2", "fetch", "-q", "--depth", "1", "--no-tags", "origin", sha)
    run("-c", "advice.detachedHead=false", "checkout", "-q", "FETCH_HEAD")
    shutil.rmtree(root / ".git", ignore_errors=True)  # no history, no remotes, no hooks
    (root / ".done").touch()
    return root


class RepoView:
    def __init__(self, root: Path):
        self.root = root.resolve()

    def _safe(self, rel: str) -> Path:
        p = (self.root / rel.lstrip("/")).resolve()
        if p != self.root and self.root not in p.parents:
            raise ValueError("path is outside the repository")
        return p

    def files(self) -> list[str]:
        out = []
        for dp, dns, fns in os.walk(self.root):
            dns[:] = [d for d in dns if d not in {".git", "node_modules", ".venv", "__pycache__"}]
            for f in fns:
                out.append(os.path.relpath(os.path.join(dp, f), self.root).replace(os.sep, "/"))
        return sorted(out)

    def list_files(self, pattern: str = "*") -> str:
        hits = [f for f in self.files() if fnmatch.fnmatch(f, pattern) or fnmatch.fnmatch(os.path.basename(f), pattern)]
        more = f"\n... {len(hits) - 300} more" if len(hits) > 300 else ""
        return "\n".join(hits[:300]) + more if hits else "no files match"

    def read_file(self, path: str, start: int = 1, end: int = 200) -> str:
        p = self._safe(path)
        if not p.is_file():
            return f"not a file: {path}"
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        start, end = max(1, start), min(len(lines), max(start, end))
        body = "\n".join(f"{i}: {lines[i - 1]}" for i in range(start, end + 1))
        return body[:MAX_READ] + (f"\n... ({len(lines)} lines total)" if end < len(lines) else "")

    def grep(self, pattern: str, glob: str = "*") -> str:
        try:
            rx = re.compile(pattern)
        except re.error as e:
            return f"bad regex: {e}"
        hits = []
        for f in self.files():
            if not (fnmatch.fnmatch(f, glob) or fnmatch.fnmatch(os.path.basename(f), glob)):
                continue
            try:
                text = (self.root / f).read_text(encoding="utf-8", errors="strict")
            except (UnicodeDecodeError, OSError):
                continue
            for i, ln in enumerate(text.splitlines(), 1):
                if rx.search(ln):
                    hits.append(f"{f}:{i}: {ln.strip()[:200]}")
                    if len(hits) >= MAX_HITS:
                        return "\n".join(hits) + "\n... more hits truncated"
        return "\n".join(hits) or "no matches"
