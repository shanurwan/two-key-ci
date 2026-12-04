import sys, pandas as pd
sys.path.insert(0, ".")
from tkci.logs import reduce_log
e = pd.read_json("results/evidence-12k.jsonl", lines=True)
p = e.pivot(index="id", columns="method", values="file")
print(pd.crosstab(p["tail"], p["reduced"]))
d = pd.read_parquet("data/cirb.parquet"); d["id"] = d.id.astype(int)
miss = p[(p["tail"]) & (~p["reduced"])].index[:2].tolist() + p[(~p["tail"]) & (~p["reduced"])].index[:3].tolist()
for i in miss:
    r = d[d.id == i].iloc[0]; out = reduce_log([dict(x) for x in r.logs])
    print("=====", i, list(r.changed_files)[:4], list(r.error_type), out["failing_steps"], out["sent_chars"])
    print(out["text"][:1500])
