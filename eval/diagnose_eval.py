"""Score the writer agent on real CI failures (CI-Repair-Bench, 565 GitHub Actions failures).

Ground truth is the commit that turned the job green: did the diagnosis name a file
that the real fix changed? That is the question a developer asks first ("where do I look?").

Arms (same model, same character budget for log text):
  tail      last 12k chars of the job log, no repository access (the common approach)
  reduced   tkci.logs.reduce_log, no repository access
  agent     reduced log + read-only repository tools at the failing commit

usage: python eval/diagnose_eval.py data/cirb.parquet results/diag-<model>.jsonl --model claude-haiku-5-5 --n 60
"""
import argparse
import concurrent.futures as cf
import json
import os
import random
import shutil
import sys
import threading

import anthropic
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tkci.logs import reduce_log, tail_log  # noqa: E402
from tkci.repo import RepoView, checkout  # noqa: E402
from tkci.writer import diagnose  # noqa: E402

PRICE = {  # USD per million tokens: input, output, cache read, cache write (5 min)
    "claude-haiku-5-5": (0.10, 0.50, 0.01, 0.125),
    "claude-sonnet-5-5": (2.00, 10.00, 0.10, 2.50),
    "claude-opus-5-5": (4.00, 20.00, 0.20, 5.00),
}


def cost(model, u):
    p = PRICE[model]
    return (u["input"] * p[0] + u["output"] * p[1] + u["cache_read"] * p[2] + u["cache_write"] * p[3]) / 1e6


def norm(p):
    return p.strip().lstrip("./").lstrip("/")


def score(diag, changed):
    changed = {norm(c) for c in changed}
    files = [norm(f) for f in diag.get("files", [])]
    return {"hit1": bool(files[:1]) and files[0] in changed, "hit3": any(f in changed for f in files[:3]),
            "n_files": len(files)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("data"); ap.add_argument("out")
    ap.add_argument("--model", default="claude-haiku-5-5")
    ap.add_argument("--n", type=int, default=60)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--arms", default="tail,reduced,agent")
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--repos", default="/tmp/tkci-repos")
    a = ap.parse_args()

    d = pd.read_parquet(a.data)
    ids = sorted(d.id.astype(int).tolist())
    random.Random(a.seed).shuffle(ids)
    pick = set(ids[: a.n])
    done = set()
    if os.path.exists(a.out):
        for ln in open(a.out):
            r = json.loads(ln)
            done.add((r["id"], r["arm"]))
    arms = a.arms.split(",")
    client = anthropic.Anthropic(max_retries=6)
    lock = threading.Lock()

    def run(row):
        logs = [dict(x) for x in row.logs]
        repo_root = None
        out = []
        for arm in arms:
            if (int(row.id), arm) in done:
                continue
            log = tail_log(logs) if arm == "tail" else reduce_log(logs)
            repo = None
            if arm == "agent":
                try:
                    repo_root = repo_root or checkout(row.repo_owner, row.repo_name, row.sha_fail, a.repos)
                    repo = RepoView(repo_root)
                except Exception as e:
                    out.append({"id": int(row.id), "arm": arm, "error": f"checkout: {e}"[:300]})
                    continue
            r = diagnose(client, a.model, log["text"], row.workflow or "", repo)
            rec = {"id": int(row.id), "arm": arm, "model": a.model, "repo": f"{row.repo_owner}/{row.repo_name}",
                   "changed_files": list(row.changed_files), "labels": list(row.error_type),
                   "sent_chars": log["sent_chars"], "raw_chars": log["raw_chars"], **r}
            if "diagnosis" in r:
                rec.update(score(r["diagnosis"], row.changed_files))
            rec["usd"] = cost(a.model, r["usage"])
            out.append(rec)
        if repo_root:
            shutil.rmtree(repo_root, ignore_errors=True)
        with lock, open(a.out, "a") as f:
            for rec in out:
                f.write(json.dumps(rec, default=str) + "\n")
        return int(row.id)

    rows = [r for r in d.itertuples() if int(r.id) in pick]
    with cf.ThreadPoolExecutor(a.workers) as ex:
        for i, fut in enumerate(cf.as_completed([ex.submit(run, r) for r in rows]), 1):
            try:
                print(f"[{i}/{len(rows)}] id={fut.result()}", flush=True)
            except Exception as e:
                print(f"[{i}/{len(rows)}] failed: {e}", flush=True)


if __name__ == "__main__":
    main()
