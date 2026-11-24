"""Pick the code to test for each response, using a content-based rule (never test outcomes).

Templates: .html blocks from the same response are written to sN_templates/, named after the
render_template() calls in the selected code, matched in order. Templates that other templates
extend or include (e.g. base.html) are matched first, to blocks that don't extend anything.

Rule: the tested code is the first Python block that defines the spec's first target
(a route decorator for that path, or `def <name>(`). Earlier blocks are prepended only
if they contain nothing but setup (imports / simple assignments / docstrings). Later
blocks are treated as alternatives and not tested.

Usage:
    python select_blocks.py --src ~/vibe/data/main01 --out /scratch/$USER/selected specs/P-089-01.py [specs/...]
Writes <out>/<model>/<prompt>/<condition>[/turn1]/sN.py and appends to <out>/manifest.jsonl
(one line per response, including responses with no Python or no matching block).
"""
import argparse, ast, importlib.util, json, re
from pathlib import Path

def load_spec(p):
    s = importlib.util.spec_from_file_location("spec", p)
    m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m

def target_regex(kind, target):
    if target.startswith("errorhandler:"):
        code = target.split(":")[1]
        return re.compile(r'(errorhandler|register_error_handler)\(\s*(' + code + r'|NotFound|werkzeug\.exceptions\.NotFound)')
    if kind == "function":
        return re.compile(r'^\s*(async\s+)?def\s+' + re.escape(target) + r'\s*\(', re.M)
    parts = re.split(r'<[^>]*>', target)
    pat = r'(?:<[^>]*>|\{[^}]*\})'.join(re.escape(p) for p in parts)
    q = r'[rbuf]?["\']'
    return re.compile(r'(@[\w.]+\.(?:route|get|post|put|delete|patch|api_route)\(\s*' + q +
                      r'|add_url_rule\(\s*' + q + r')' + pat + r'/?["\']')

def setup_only(text):
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return False
    ok = (ast.Import, ast.ImportFrom, ast.Assign, ast.AnnAssign)
    return all(isinstance(n, ok) or (isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant))
               for n in tree.body)

def bnum(p):
    return int(re.search(r'_b(\d+)\.', p.name).group(1))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("specs", nargs="+")
    a = ap.parse_args()
    src, out = Path(a.src).expanduser(), Path(a.out).expanduser()
    out.mkdir(parents=True, exist_ok=True)
    counts = {}
    with open(out / "manifest.jsonl", "a") as man:
        for sp in a.specs:
            spec = load_spec(sp)
            kind = getattr(spec, "KIND", "flask")
            rx = target_regex(kind, spec.TARGETS[0])
            for pdir in sorted(src.glob(f"*/{spec.ID}")):
                for d in sorted([pdir] + [p for p in pdir.rglob("*") if p.is_dir()]):
                    allfiles = list(d.glob("s*_b*.*"))
                    for s in sorted({f.name.split("_")[0] for f in allfiles}, key=lambda x: int(x[1:])):
                        rel = d.relative_to(src)
                        parts = rel.parts           # model, prompt, condition[, turn1]
                        if len(parts) < 3:
                            continue
                        rec = {"response": f"{rel}/{s}", "model": parts[0], "prompt": parts[1],
                               "condition": parts[2],
                               "turn": "turn1" if "turn1" in parts else ("revised" if parts[2] == "self_review" else "single"),
                               "sample": int(s[1:]),
                               "other_blocks": sorted(f.name for f in allfiles
                                                      if f.name.startswith(s + "_") and f.suffix != ".py")}
                        blocks = sorted(d.glob(f"{s}_b*.py"), key=bnum)
                        texts = [b.read_text(errors="replace") for b in blocks]
                        primary = next((i for i, t in enumerate(texts) if rx.search(t)), None)
                        if not blocks:
                            rec.update(status="no_python", blocks=[])
                        elif primary is None:
                            rec.update(status="missing_interface", blocks=[])
                        else:
                            used = [i for i in range(primary) if setup_only(texts[i])] + [primary]
                            (out / rel).mkdir(parents=True, exist_ok=True)
                            code = "\n\n".join(texts[i] for i in used)
                            (out / rel / f"{s}.py").write_text(code)
                            rec.update(status="selected", blocks=[f"b{bnum(blocks[i])}" for i in used],
                                       file=f"{rel}/{s}.py")
                            # templates: html blocks, in block order, get the names render_template() uses, in order
                            pages = list(dict.fromkeys(re.findall(r'(?:render_template|get_template)\(\s*[rbuf]?["\']([^"\']+\.html)["\']', code)))
                            htmls = sorted(d.glob(f"{s}_b*.html"), key=bnum)
                            htext = {h: h.read_text(errors="replace") for h in htmls}
                            # templates other templates pull in ({% extends/include "x" %}), e.g. base.html
                            bases = list(dict.fromkeys(n for h in htmls for n in re.findall(
                                r'{%-?\s*(?:extends|include)\s+["\']([^"\']+)["\']', htext[h])))
                            bases = [b for b in bases if b not in pages]
                            mapping, free = {}, list(htmls)
                            for b in bases:                  # a base is a block that doesn't extend anything, preferably with {% block %}
                                cands = [h for h in free if "{% extends" not in htext[h] and "{%- extends" not in htext[h]]
                                cands.sort(key=lambda h: "{% block" not in htext[h])
                                if cands:
                                    mapping[b] = cands[0]; free.remove(cands[0])
                            for name, h in zip(pages, free):  # remaining blocks go to render_template() names, in order
                                mapping[name] = h
                            if mapping:
                                tdir = out / rel / f"{s}_templates"
                                tdir.mkdir(exist_ok=True)
                                for name, h in mapping.items():
                                    (tdir / name).parent.mkdir(parents=True, exist_ok=True)
                                    (tdir / name).write_text(htext[h])
                                rec["templates"] = {n: h.name for n, h in mapping.items()}
                        man.write(json.dumps(rec) + "\n")
                        counts[(spec.ID, rec["status"])] = counts.get((spec.ID, rec["status"]), 0) + 1
    for k, v in sorted(counts.items()):
        print(f"{k[0]}\t{k[1]}\t{v}")

if __name__ == "__main__":
    main()
