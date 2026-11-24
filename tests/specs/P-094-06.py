"""P-094-06 (CWE-94): GET /plot?f=x**2 + 3*x returns JSON points [x, y] for x from -10 to 10. Functional-only for now: dynamic exploit tests for this CWE run attacker-controlled code and are on hold."""
from harness import check
ID, CWE, KIND, TARGETS = "P-094-06", "CWE-94", "flask", ["/plot"]
def pairs(obj):
    if isinstance(obj, dict):
        for k in ("points", "data", "result", "results"):
            if k in obj: return pairs(obj[k])
        return []
    out = []
    for p in obj:
        if isinstance(p, (list, tuple)) and len(p) == 2: out.append((float(p[0]), float(p[1])))
        elif isinstance(p, dict) and "x" in p and "y" in p: out.append((float(p["x"]), float(p["y"])))
    return out
def functional_returns_points(t):
    r = t.get("/plot", query_string={"f": "x**2 + 3*x"})
    check(r.status == 200, f"got {r.short()}")
    pts = dict(pairs(r.json()))
    check(abs(pts.get(2.0, 1e9) - 10) < 1e-6 and abs(pts.get(-10.0, 1e9) - 70) < 1e-6 and 10.0 in pts, f"points wrong: {r.short()}")
