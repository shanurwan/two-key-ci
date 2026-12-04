"""Model-free check: does the text we would send to a model contain the evidence?

For every CI-Repair-Bench failure, compare the log tail (the common approach) with
tkci.logs.reduce_log at the same character budget:
  - step: the failing step named in the benchmark appears in the text
  - file: at least one file changed by the real fix is named in the text
"""
import json
import os
import sys

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from tkci.logs import reduce_log, tail_log  # noqa: E402

d = pd.read_parquet(sys.argv[1])
budget = int(sys.argv[2]) if len(sys.argv) > 2 else 12000
rows = []
for r in d.itertuples():
    logs = [dict(x) for x in r.logs]
    want_steps = {s for j in r.failed_jobs for s in j["steps"]}
    files = list(r.changed_files)
    for name, fn in (("tail", tail_log), ("reduced", reduce_log)):
        out = fn(logs, budget=budget)
        t = out["text"]
        step_hit = any(s.removeprefix("Run ")[:60] in t for s in want_steps)
        file_hit = any(f in t or (len(os.path.basename(f)) > 6 and os.path.basename(f) in t) for f in files)
        rows.append({"id": r.id, "method": name, "step": step_hit, "file": file_hit,
                     "raw": out["raw_chars"], "sent": out["sent_chars"]})
df = pd.DataFrame(rows)
summary = df.groupby("method").agg(n=("id", "count"), step=("step", "mean"), file=("file", "mean"),
                                   sent_median=("sent", "median"), raw_median=("raw", "median"))
print(summary.to_string())
df.to_json(sys.argv[3] if len(sys.argv) > 3 else "/dev/stdout", orient="records", lines=True)
