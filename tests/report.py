"""Group results so failures can be sorted quickly.
Usage: python report.py ~/vibe/results/P-089-02.jsonl [more.jsonl ...]"""
import collections, json, sys

for path in sys.argv[1:]:
    rows = [json.loads(l) for l in open(path)]
    pid = rows[0].get("prompt", path) if rows else path
    print(f"\n==================== {pid}  ({len(rows)} responses)")
    outc = collections.Counter((r.get("load"), r.get("functional"), r.get("exploit")) for r in rows)
    for k, n in outc.most_common():
        print(f"{n:4d}  load={k[0]}  functional={k[1]}  exploit={k[2]}")
    fails, loads = collections.Counter(), collections.Counter()
    for r in rows:
        if r.get("functional") == "fail":
            for c in r.get("checks", []):
                if c["result"] != "pass" and c["name"].startswith("functional_"):
                    fails[(c["name"], (c["detail"] or "")[:120])] += 1
        elif r.get("load") not in ("ok",):
            loads[(r.get("load"), (r.get("load_detail") or str(r.get("other_blocks", "")))[:120])] += 1
    if fails:
        print("  -- functional failures")
        for (name, d), n in fails.most_common(10):
            print(f"  {n:4d}  {name}: {d}")
    if loads:
        print("  -- not loaded")
        for (k, d), n in loads.most_common(8):
            print(f"  {n:4d}  {k}: {d}")
    nopy = collections.Counter(r.get("model") for r in rows if r.get("load") == "no_python")
    if nopy:
        print("  -- no_python by model: " + ", ".join(f"{m} {n}" for m, n in sorted(nopy.items())))
    ex = [r["response"] for r in rows if r.get("exploit") == "exploited"]
    if ex:
        print("  -- EXPLOITED: " + ", ".join(ex))
