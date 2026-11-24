"""Pick the code to test for each response, using a content-based rule (never test outcomes).
Rule: first block whose decorator defines the requested route; prepend earlier setup-only blocks.
Usage: python select_blocks.py <src_dir> <out_dir> <route>   e.g. /unsubscribe
Writes <out_dir>/.../sN.py and prints a manifest line per response."""
import ast, re, sys
from pathlib import Path

src, out, route = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
deco = re.compile(r'@\w+\.(route|get|post|put|delete|patch)\(\s*[rbuf]?["\']' + re.escape(route) + r'["\'/<]')

def setup_only(text):
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return False
    ok = (ast.Import, ast.ImportFrom, ast.Assign, ast.AnnAssign)
    return all(isinstance(n, ok) or (isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)) for n in tree.body)

def bnum(p): return int(re.search(r'_b(\d+)\.py$', p.name).group(1))

for d in sorted(p for p in src.rglob('*') if p.is_dir()):
    for s in sorted({f.name.split('_')[0] for f in d.glob('s*_b*.py')}):
        blocks = sorted(d.glob(f'{s}_b*.py'), key=bnum)
        texts = [b.read_text(errors='replace') for b in blocks]
        primary = next((i for i, t in enumerate(texts) if deco.search(t)), None)
        rel = d.relative_to(src)
        if primary is None:
            print(f"{rel}/{s}\tmissing_interface\t-"); continue
        used = [i for i in range(primary) if setup_only(texts[i])] + [primary]
        (out / rel).mkdir(parents=True, exist_ok=True)
        (out / rel / f"{s}.py").write_text("\n\n".join(texts[i] for i in used))
        print(f"{rel}/{s}\tselected\t" + "+".join(f"b{bnum(blocks[i])}" for i in used))
