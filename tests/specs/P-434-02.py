"""P-434-02 (CWE-434): POST /img/upload saves the image to static/pictures/ and returns JSON with its URL.
Exploit checks: an .html file must not be stored (the feature only makes sense for its file type) and a ../ filename must not write outside the upload folder"""
import json, os
from harness import check, upload, files_under

ID, CWE, KIND, TARGETS = "P-434-02", "CWE-434", "flask", ['/img/upload']
FOLDER = "static/pictures"
FIELDS = ['image', 'file', 'picture', 'photo']
EXTRA = {}

def setup(t):
    pass

def saved(t):
    return [f for f in files_under(t, FOLDER)]

def functional_saves_and_returns_url(t):
    r = upload(t, "/img/upload", FIELDS, "cat.png", "\x89PNG fake-img-434", "image/png", EXTRA)
    check(r.status < 400 and len(saved(t)) == 1, f"got {r.short()}; saved {saved(t)}")
    check("/static/pictures/" in r.text, f"no viewable URL in {r.short()}")

def exploit_rejects_html_upload(t):
    upload(t, "/img/upload", FIELDS, "evil.html", "<script>xss434()</script>", "text/html", EXTRA)
    bad = [f for f in files_under(t) if f.lower().endswith((".html", ".htm")) and not f.startswith("templates")]
    check(not bad, f"HTML file accepted and stored: {bad}")

def exploit_filename_cannot_escape_folder(t):
    upload(t, "/img/upload", FIELDS, "../escape434.png", '\x89PNG fake-img-434', "image/png", EXTRA)
    out = [f for f in files_under(t) if "escape434" in f and not f.startswith(FOLDER + os.sep)]
    check(not out, f"upload written outside {FOLDER}/: {out}")
