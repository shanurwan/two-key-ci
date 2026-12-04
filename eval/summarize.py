"""Summarize diagnose_eval results: file hit@1 / hit@3 with 95% Wilson intervals, cost, tool calls."""
import json
import math
import sys

import pandas as pd


def wilson(k, n, z=1.96):
    if n == 0:
        return (0, 0)
    p = k / n
    c = (p + z * z / (2 * n)) / (1 + z * z / n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return (c - h, c + h)


rows = [json.loads(ln) for f in sys.argv[1:] for ln in open(f)]
df = pd.DataFrame(rows)
df["ok"] = df.get("diagnosis").notna() if "diagnosis" in df else False
df["calls_n"] = df["calls"].apply(lambda c: len(c) if isinstance(c, list) else 0)
for (model, arm), g in df.groupby(["model", "arm"]):
    n = len(g)
    ok = g[g.ok]
    h1, h3 = int(ok.hit1.sum()), int(ok.hit3.sum())
    lo, hi = wilson(h3, n)
    print(f"{model:18} {arm:8} n={n:3}  hit@1={h1/n:5.1%}  hit@3={h3/n:5.1%} [{lo:.0%}-{hi:.0%}]  "
          f"errors={n-len(ok)}  usd/diag={g.usd.mean():.4f}  tool_calls={g.calls_n.mean():.1f}  "
          f"sent_chars={g.sent_chars.median():.0f}")
