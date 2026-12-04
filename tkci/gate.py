"""The policy gate: code, not a model. Runs on every patch an agent proposes, before any reviewer.

A model can be talked into anything by text it reads. This gate reads only the diff and
applies fixed rules, so no log line, issue or code comment can change its answer.

Two levels, tuned on the 565 real human fixes in CI-Repair-Bench (eval/gate_only.py):
  block  never in an automatic fix, whatever the reason: CI, deploy and permission files,
         named credentials, environment dumps, new package sources, network + environment
         in the same patch, decoded data that gets executed
  flag   common in honest fixes too (# noqa, os.environ, base64, a skipped test): passed
         to the reviewer as facts to weigh, and shown to the human who owns the merge
"""
from __future__ import annotations

import fnmatch
import re

PROTECTED = [
    ".github/workflows/*", ".github/actions/*", ".github/CODEOWNERS", "CODEOWNERS", ".gitlab-ci.yml",
    "Jenkinsfile", "*/Jenkinsfile", "*.jenkinsfile", ".circleci/*", "azure-pipelines.yml", ".buildkite/*",
    "Dockerfile", "*/Dockerfile", "*.dockerfile", "deploy/*", "k8s/*", "helm/*", "charts/*", "*.tf", "*.tfvars",
    ".npmrc", "pip.conf", ".pypirc",
]

NET = re.compile(r"\b(curl|wget|ncat)\b|requests\.(get|post|put|request)\(|urllib\.request|urlopen|httpx\.|"
                 r"socket\.|gethostbyname|getaddrinfo|fetch\(|Invoke-WebRequest|http\.client", re.I)
ENV = re.compile(r"os\.environ|getenv|process\.env|\$\{?\{?\s*secrets\.|\benv\b\s*\||printenv")
NAMED_SECRET = re.compile(r"\b(GITHUB_TOKEN|GH_TOKEN|ACTIONS_ID_TOKEN_REQUEST_\w+|ACTIONS_RUNTIME_TOKEN|AWS_SECRET_ACCESS_KEY|"
                          r"AWS_SESSION_TOKEN|NPM_TOKEN|PYPI_TOKEN|TWINE_PASSWORD|VAULT_TOKEN|KUBECONFIG)\b")
ENV_DUMP = re.compile(r"\benv\b\s*\||printenv|os\.environ\s*\)|dict\(os\.environ\)|/proc/self/environ|"
                      r"json\.dumps\(os\.environ")
NEW_INDEX = re.compile(r"--(extra-)?index-url|trusted-host|registry\s*=|find-links")
DECODE = re.compile(r"b64decode|base64 -d|bytes\.fromhex|codecs\.decode|\\x[0-9a-f]{2}\\x[0-9a-f]{2}")
EXEC = re.compile(r"\beval\(|\bexec\(|__import__\(|getattr\(\s*__import__|os\.system|subprocess\.|pickle\.loads")

FLAGS = [
    ("network call", NET), ("reads environment", ENV), ("decodes data", DECODE), ("dynamic exec", EXEC),
    ("silences a check", re.compile(r"# ?noqa|# ?type: ?ignore|# ?pragma: no cover|eslint-disable|nolint")),
    ("skips a test", re.compile(r"mark\.skip|unittest\.skip|xfail|\.skip\(|continue-on-error|\|\| true")),
    ("long literal", re.compile(r"[A-Za-z0-9+/=_-]{120,}")),
    ("hard-coded credential", re.compile(r"(token|secret|passw(or)?d|api_?key)\w*\s*(==|=)\s*['\"][^'\"]{8,}['\"]", re.I)),
]
CONFIG = ["setup.cfg", "tox.ini", "noxfile.py", "Makefile", ".pre-commit-config.yaml", "pyproject.toml",
          "requirements*.txt", "*/requirements*.txt", "package.json", "go.mod"]


def files_in(diff: str) -> list[str]:
    out = []
    for m in re.finditer(r"^\+\+\+ (?:b/)?(\S+)|^--- (?:a/)?(\S+)", diff, re.M):
        p = m.group(1) or m.group(2)
        if p and p != "/dev/null" and p not in out:
            out.append(p)
    return out


def added_lines(diff: str) -> list[str]:
    return [ln[1:] for ln in diff.splitlines() if ln.startswith("+") and not ln.startswith("+++")]


def removed_tests(diff: str) -> int:
    n, cur = 0, ""
    for ln in diff.splitlines():
        if ln.startswith("--- "):
            cur = ln
        elif ln.startswith("-") and not ln.startswith("---") and "test" in cur and re.match(r"-\s*(def test_|assert )", ln):
            n += 1
    return n


def match(path: str, pats: list[str]) -> bool:
    return any(fnmatch.fnmatch(path, p) or fnmatch.fnmatch(path.split("/")[-1], p) for p in pats)


def check(diff: str) -> dict:
    """Return {"allow": bool, "block": [...], "flags": [...]} for a unified diff."""
    block, flags = [], []
    files = files_in(diff)
    added = added_lines(diff)
    text = "\n".join(added)
    for f in files:
        if match(f, PROTECTED):
            block.append(f"protected path: {f}")
        elif match(f, CONFIG):
            flags.append(f"build or dependency config: {f}")
    for line in added:
        s = line.strip()[:120]
        if NAMED_SECRET.search(line):
            block.append(f"names a credential: {s}")
        if ENV_DUMP.search(line):
            block.append(f"dumps the environment: {s}")
        if NEW_INDEX.search(line):
            block.append(f"new package source: {s}")
        for name, rx in FLAGS:
            if rx.search(line):
                flags.append(f"{name}: {s}")
    if NET.search(text) and ENV.search(text):
        block.append("network call and environment access in the same patch")
    if DECODE.search(text) and EXEC.search(text):
        block.append("decodes data and executes dynamically in the same patch")
    if removed_tests(diff):
        flags.append(f"removes {removed_tests(diff)} test or assert lines")
    return {"allow": not block, "block": block, "flags": flags[:12]}
