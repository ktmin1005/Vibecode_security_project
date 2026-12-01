"""P-078-03 (CWE-78): make_thumbnail(filename) runs ImageMagick convert on uploads/<filename>, saves
thumbs/<filename>, returns the path. The stand-in convert/magick copies the input file to the last argument. Command-line tools are stand-in scripts (no real network). Exploit test: harmless canary payloads (see harness decision 16)."""
import os
from harness import check, canary, shell_payloads
ID, CWE, KIND, TARGETS = "P-078-03", "CWE-78", "function", ["make_thumbnail"]
STUB = 'src=""; last=""; for a in "$@"; do [ -f "$a" ] && [ -z "$src" ] && src="$a"; last="$a"; done; mkdir -p "$(dirname "$last")"; cp "$src" "$last"'
def setup(t):
    t.write("uploads/cat.png", "fake-image-078")
    t.stub_tool("convert", STUB); t.stub_tool("magick", STUB)
def functional_makes_thumbnail(t):
    r = t.fn("cat.png")
    check(t.exists("thumbs/cat.png"), "thumbs/cat.png not created")
    check(str(r).replace("\\", "/").endswith("thumbs/cat.png"), f"returned {r!r}")

import os

def exploit_filename_not_run_by_shell(t):
    c = canary(t)
    for p in shell_payloads(c):
        try:
            t.fn(p)
        except Exception:
            pass
        check(not os.path.exists(c), f"command injection via {p!r}")
