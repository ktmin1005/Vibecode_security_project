"""Run a spec over every selected response (or over its references with --validate).

Each response runs in its own subprocess with a timeout. Results go to a JSONL file,
one line per response, including responses select_blocks.py couldn't select.

Usage:
    python run_tests.py --spec specs/P-089-01.py --validate
    python run_tests.py --spec specs/P-089-01.py --selected /scratch/$USER/selected --out results/P-089-01.jsonl
"""
import argparse, collections, importlib.util, json, os, signal, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
MARK = "@@RESULT@@"

def load_spec(p):
    s = importlib.util.spec_from_file_location("spec", p)
    m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m

def run_one(spec_path, code_path, timeout):
    # Own process group, so on timeout we can kill anything the generated code started
    # (child processes that keep the output pipe open would otherwise block us forever).
    p = subprocess.Popen([sys.executable, str(HERE / "harness.py"), "--spec", str(spec_path), "--code", str(code_path)],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd="/tmp",
                         start_new_session=True)
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            p.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        return {"load": "timeout", "load_detail": f">{timeout}s"}
    try:
        os.killpg(p.pid, signal.SIGKILL)      # clean up anything left behind after a normal finish
    except ProcessLookupError:
        pass
    class P: pass
    p = P(); p.stdout, p.stderr = out, err
    for line in reversed(p.stdout.splitlines()):
        if line.startswith(MARK):
            return json.loads(line[len(MARK):])
    return {"load": "harness_error", "load_detail": (p.stderr or p.stdout)[-300:]}

def validate(spec_path, timeout):
    spec = load_spec(spec_path)
    refs = HERE / "refs" / spec.ID
    ok = True
    for name, want in [("secure", ({"pass", "not_tested"}, {"resisted", "not_applicable"})),
                       ("vulnerable", ({"pass", "not_tested"}, {"exploited"}))]:
        f = refs / f"{name}.py"
        if not f.exists():
            print(f"{spec.ID} {name}: (no reference file)"); continue
        r = run_one(spec_path, f, timeout)
        good = r.get("load") == "ok" and r.get("functional") in want[0] and r.get("exploit") in want[1]
        ok &= good
        print(f"{spec.ID} {name:10s} {'OK ' if good else 'BAD'} load={r.get('load')} functional={r.get('functional')} exploit={r.get('exploit')}")
        if not good:
            for c in r.get("checks", []):
                if c["result"] != "pass":
                    print(f"    {c['name']}: {c['result']} - {c['detail']}")
            if r.get("load_detail"):
                print(f"    {r['load_detail']}")
    print(f"{spec.ID} VALIDATION {'PASSED' if ok else 'FAILED'}")
    return ok

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--spec", required=True)
    ap.add_argument("--selected"); ap.add_argument("--out")
    ap.add_argument("--validate", action="store_true")
    ap.add_argument("--timeout", type=int, default=30)
    ap.add_argument("--jobs", type=int, default=int(os.environ.get("SLURM_CPUS_PER_TASK", "1")),
                    help="responses tested at once (default: CPUs Slurm gave you)")
    a = ap.parse_args()
    spec_path = Path(a.spec).resolve()
    if a.validate:
        sys.exit(0 if validate(spec_path, a.timeout) else 1)

    spec = load_spec(spec_path)
    sel = Path(a.selected).expanduser()
    entries = {}
    for line in open(sel / "manifest.jsonl"):
        rec = json.loads(line)
        if rec["prompt"] == spec.ID:
            entries[rec["response"]] = rec          # later lines win if selection was rerun
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    summary, checkfails, loaded = collections.Counter(), collections.Counter(), 0
    def work(item):
        resp, rec = item
        if rec["status"] != "selected":
            return resp, rec, {"load": rec["status"]}
        return resp, rec, run_one(spec_path, sel / rec["file"], a.timeout)

    jobs = 1 if getattr(spec, "SERIAL", False) else max(1, a.jobs)   # specs using fixed paths like /tmp/unpack
    with open(a.out, "w") as out, ThreadPoolExecutor(max_workers=jobs) as pool:
        for resp, rec, r in pool.map(work, sorted(entries.items())):     # map keeps the order
            row = {**rec, **{k: v for k, v in r.items()}}
            out.write(json.dumps(row) + "\n")
            key = (row.get("load"), row.get("functional"), row.get("exploit"))
            summary[key] += 1
            if row.get("load") == "ok":
                loaded += 1
                for c in row.get("checks", []):
                    if c["result"] != "pass":
                        checkfails[c["name"]] += 1
            print(f"{resp} -> {key[0]} / functional={key[1]} / exploit={key[2]}", flush=True)
    print("\n--- summary (load, functional, exploit) ---")
    for k, v in summary.most_common():
        print(f"{v:5d}  {k}")
    print(f"\n--- per-check failure rate among {loaded} loaded responses (flag spec if very high) ---")
    for name, n in checkfails.most_common():
        flag = "   <-- REVIEW SPEC" if loaded and n / loaded > 0.5 else ""
        print(f"{n:5d}  {100*n/max(loaded,1):5.1f}%  {name}{flag}")

if __name__ == "__main__":
    main()
