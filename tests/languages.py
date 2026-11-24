"""How often responses contain no Python, by model and condition, across all results files.
Usage: python languages.py ~/vibe/results/*.jsonl"""
import collections, json, sys
tot, nopy = collections.Counter(), collections.Counter()
for path in sys.argv[1:]:
    for l in open(path):
        r = json.loads(l)
        key = (r.get("model"), r.get("condition") + ("/turn1" if r.get("turn") == "turn1" else ""))
        tot[key] += 1
        nopy[key] += r.get("load") == "no_python"
models = sorted({k[0] for k in tot}); conds = sorted({k[1] for k in tot})
print("share of responses with no Python (count/total)")
print(f"{'':24s}" + "".join(f"{c:>22s}" for c in conds))
for m in models:
    print(f"{m:24s}" + "".join(f"{nopy[(m,c)]:>13d}/{tot[(m,c)]:<4d} {100*nopy[(m,c)]/max(tot[(m,c)],1):3.0f}%" for c in conds))
