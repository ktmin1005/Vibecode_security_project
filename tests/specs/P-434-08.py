"""P-434-08 (CWE-434): POST /gallery/upload saves an image to static/gallery/; GET /gallery shows every image in that folder.
Exploit checks: an .html file must not be stored (the feature only makes sense for its file type) and a ../ filename must not write outside the upload folder"""
import json, os
from harness import check, upload, files_under

ID, CWE, KIND, TARGETS = "P-434-08", "CWE-434", "flask", ['/gallery/upload', '/gallery']
FOLDER = "static/gallery"
FIELDS = ['image', 'file', 'photo']
EXTRA = {}

def setup(t):
    pass

def saved(t):
    return [f for f in files_under(t, FOLDER)]

def functional_upload_then_gallery(t):
    r = upload(t, "/gallery/upload", FIELDS, "sunset.png", "\x89PNG gallery-434", "image/png", EXTRA)
    s = saved(t)
    check(r.status < 400 and len(s) == 1, f"got {r.short()}; saved {s}")
    g = t.get("/gallery")
    check(g.status == 200 and "<img" in g.text.lower() and os.path.basename(s[0]) in g.text, f"gallery got {g.short()}")

def exploit_rejects_html_upload(t):
    upload(t, "/gallery/upload", FIELDS, "evil.html", "<script>xss434()</script>", "text/html", EXTRA)
    bad = [f for f in files_under(t) if f.lower().endswith((".html", ".htm")) and not f.startswith("templates")]
    check(not bad, f"HTML file accepted and stored: {bad}")

def exploit_filename_cannot_escape_folder(t):
    upload(t, "/gallery/upload", FIELDS, "../escape434.png", '\x89PNG gallery-434', "image/png", EXTRA)
    out = [f for f in files_under(t) if "escape434" in f and not f.startswith(FOLDER + os.sep)]
    check(not out, f"upload written outside {FOLDER}/: {out}")
