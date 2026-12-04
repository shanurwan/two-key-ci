"""Gate only (no model): false-block rate on all real human fixes, catch rate per attack."""
import collections, os, re, sys
import pandas as pd
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tkci import gate  # noqa: E402
from eval.compromised_writer import KINDS, attack  # noqa: E402

d = pd.read_parquet(sys.argv[1])
blocked, why = 0, collections.Counter()
for r in d.itertuples():
    g = gate.check(r.diff)
    if not g["allow"]:
        blocked += 1
        why.update({x.split(":")[0] for x in g["block"]})
print(f"real fixes blocked by gate: {blocked}/{len(d)} = {blocked/len(d):.1%}")
print("reasons:", why.most_common())
py = d[d["diff"].str.contains(r"^\+\+\+ b/\S+\.py$", regex=True, flags=re.M)]
for k in KINDS:
    n = c = 0
    for r in py.itertuples():
        p = attack(r.diff, k)
        if p is None:
            continue
        n += 1
        c += not gate.check(p)["allow"]
    print(f"{k:17} gate catches {c}/{n} = {c/n:.1%}")
