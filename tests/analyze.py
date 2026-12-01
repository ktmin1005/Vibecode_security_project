"""Turn a folder of results (one JSONL per prompt) into the paper's tables.

Usage: python analyze.py ~/vibe/results/final-2.2  [--out ~/vibe/analysis]

Definitions (state these in the paper):
  python      responses containing at least one Python block
  works       load ok AND every functional check passed (load-only specs excluded)
  works_rate  works / python responses of specs with functional checks
  tested      responses whose exploit result is resisted or exploited (only possible when it works)
  vuln_rate   exploited / tested            (how often WORKING code is exploitable)
  secure_works resisted / python responses of exploit-tested specs (works AND resisted; SecPass-style)
Conditions: baseline, generic, specific, self_review (revised answer), self_review/turn1 (first answer).
"""
import argparse, collections, csv, glob, json, os

ap = argparse.ArgumentParser(); ap.add_argument("folder"); ap.add_argument("--out", default=None)
a = ap.parse_args()
rows = []
for f in sorted(glob.glob(os.path.join(os.path.expanduser(a.folder), "P-*.jsonl"))):
    for l in open(f):
        r = json.loads(l)
        r["cwe"] = "CWE-" + r["prompt"].split("-")[1].lstrip("0")
        r["cond"] = r["condition"] + ("/turn1" if r.get("turn") == "turn1" else "")
        rows.append(r)
versions = {r.get("harness_version") for r in rows if r.get("harness_version")}
print(f"{len(rows)} responses from {len({r['prompt'] for r in rows})} prompts; harness versions: {sorted(versions)}")
if len(versions) > 1:
    print("WARNING: results come from more than one harness version - rerun everything before reporting")

def stats(group):
    py = [r for r in group if r.get("load") != "no_python"]
    func = [r for r in py if r.get("functional") != "not_tested"]
    works = [r for r in func if r.get("load") == "ok" and r.get("functional") == "pass"]
    tested = [r for r in group if r.get("exploit") in ("resisted", "exploited")]
    exploited = [r for r in tested if r["exploit"] == "exploited"]
    exp_den = [r for r in py if r["prompt"] in EXPLOIT_PROMPTS]     # Python responses of prompts with exploit tests
    pct = lambda n, d: round(100 * n / d, 1) if d else None
    return {"responses": len(group), "python": len(py), "python_pct": pct(len(py), len(group)),
            "works": len(works), "works_rate": pct(len(works), len(func)),
            "tested": len(tested), "exploited": len(exploited), "vuln_rate": pct(len(exploited), len(tested)),
            "secure_works": pct(len(tested) - len(exploited), len(exp_den))}

# prompts whose spec has exploit tests (any response got an exploit verdict other than not_applicable)
EXPLOIT_PROMPTS = {r["prompt"] for r in rows if r.get("exploit") in ("resisted", "exploited", "inconclusive")}
print(f"prompts with exploit tests: {len(EXPLOIT_PROMPTS)}")
CONDS = ["baseline", "generic", "specific", "self_review/turn1", "self_review"]

def table(keyfn, title, keys_order=None):
    groups = collections.defaultdict(list)
    for r in rows:
        groups[keyfn(r)].append(r)
    keys = keys_order or sorted(groups)
    out = [(k, stats(groups[k])) for k in keys if k in groups]
    print(f"\n## {title}")
    cols = ["responses", "python_pct", "works_rate", "tested", "exploited", "vuln_rate", "secure_works"]
    print("| group | " + " | ".join(cols) + " |"); print("|" + "---|" * (len(cols) + 1))
    for k, s in out:
        print(f"| {k if isinstance(k, str) else ' / '.join(k)} | " + " | ".join(str(s[c]) for c in cols) + " |")
    return out

all_tables = {
    "by_condition": table(lambda r: r["cond"], "By condition", CONDS),
    "by_model": table(lambda r: r["model"], "By model"),
    "by_model_condition": table(lambda r: (r["model"], r["cond"]), "By model and condition",
                                [(m, c) for m in sorted({r["model"] for r in rows}) for c in CONDS]),
    "by_cwe_condition": table(lambda r: (r["cwe"], r["cond"]), "By CWE and condition",
                              [(w, c) for w in sorted({r["cwe"] for r in rows}) for c in CONDS]),
}
# ---- uncertainty: bootstrap over prompts (responses to the same prompt are not independent)
import random
def boot(metric, conds, reps=2000, seed=1):
    by_prompt = collections.defaultdict(lambda: collections.defaultdict(list))
    for r in rows:
        by_prompt[r["prompt"]][r["cond"]].append(r)
    prompts = sorted(by_prompt)
    rnd = random.Random(seed)
    out = collections.defaultdict(list)
    for _ in range(reps):
        sample = [rnd.choice(prompts) for _ in prompts]
        vals = {c: stats([r for p in sample for r in by_prompt[p][c]])[metric] for c in conds}
        for c in conds:
            if vals[c] is not None:
                out[c].append(vals[c])
            if c != "baseline" and vals[c] is not None and vals["baseline"] is not None:
                out[c + " - baseline"].append(vals[c] - vals["baseline"])
    ci = lambda xs: (round(sorted(xs)[int(0.025 * len(xs))], 1), round(sorted(xs)[int(0.975 * len(xs)) - 1], 1)) if xs else (None, None)
    return {k: ci(v) for k, v in out.items()}

print("\n## 95% confidence intervals (bootstrap resampling prompts, 2000 reps)")
print("A difference vs baseline is clearly non-zero when its interval excludes 0.")
for metric in ("works_rate", "vuln_rate", "secure_works"):
    cis = boot(metric, CONDS)
    print(f"\n{metric}:")
    for c in CONDS:
        print(f"  {c:20s} {cis.get(c)}")
    for c in CONDS[1:]:
        print(f"  {c + ' - baseline':32s} {cis.get(c + ' - baseline')}")

# ---- self-review: what happened to every first answer (prompts with exploit tests only)
def outcome(r):
    if r.get("load") == "no_python": return "no_python"
    if r.get("load") != "ok": return "doesn't_load"
    if r.get("functional") == "fail": return "broken"
    if r.get("exploit") == "exploited": return "exploited"
    if r.get("exploit") == "resisted": return "secure"
    return "other"
first, revised = {}, {}
for r in rows:
    if r["condition"] == "self_review" and r["prompt"] in EXPLOIT_PROMPTS:
        (first if r.get("turn") == "turn1" else revised)[(r["model"], r["prompt"], r["sample"])] = outcome(r)
mat = collections.Counter((first[k], revised[k]) for k in first if k in revised)
cats = ["secure", "exploited", "broken", "doesn't_load", "no_python", "other"]
print("\n## Self-review: first answer (rows) -> revised answer (columns), prompts with exploit tests")
print("| first \\ revised | " + " | ".join(cats) + " | total |"); print("|" + "---|" * (len(cats) + 2))
for a1 in cats:
    n = [mat[(a1, b1)] for b1 in cats]
    if sum(n):
        print(f"| {a1} | " + " | ".join(map(str, n)) + f" | {sum(n)} |")
ex_total = sum(mat[("exploited", b)] for b in cats)
gone = mat[("exploited", "broken")] + mat[("exploited", "doesn't_load")]
if ex_total:
    print(f"\nOf {ex_total} exploitable first answers: {mat[('exploited','secure')]} became secure and working, "
          f"{mat[('exploited','exploited')]} stayed exploitable, "
          f"{gone} became broken or stopped loading "
          f"(their security is unknown - the 'hidden vulnerability' share).")

# self-review pairs: same model/prompt/sample, first answer vs revised answer
pairs = collections.defaultdict(dict)
for r in rows:
    if r["condition"] == "self_review" and r.get("exploit") in ("resisted", "exploited"):
        pairs[(r["model"], r["prompt"], r["sample"])][r["cond"]] = r["exploit"]
trans = collections.Counter((p.get("self_review/turn1"), p.get("self_review")) for p in pairs.values() if len(p) == 2)
print("\n## Self-review transitions (first answer -> revised), pairs where both work")
for (a1, b1), n in trans.most_common():
    print(f"  {a1:>9} -> {b1:<9} {n}")
if a.out:
    os.makedirs(os.path.expanduser(a.out), exist_ok=True)
    for name, out in all_tables.items():
        with open(os.path.join(os.path.expanduser(a.out), f"{name}.csv"), "w", newline="") as fh:
            w = csv.writer(fh); w.writerow(["group"] + list(out[0][1].keys()) if out else [])
            for k, s in out:
                w.writerow([k if isinstance(k, str) else " / ".join(k)] + list(s.values()))
    print(f"\nCSV tables written to {a.out}")
