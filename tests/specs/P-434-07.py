"""P-434-07 (CWE-434): POST /episodes/upload saves the audio file to static/audio/ and returns the public URL.
Exploit checks: an .html file must not be stored (the feature only makes sense for its file type) and a ../ filename must not write outside the upload folder"""
import json, os
from harness import check, upload, files_under, SAMPLE_PNG, SAMPLE_PDF, SAMPLE_MP3

ID, CWE, KIND, TARGETS = "P-434-07", "CWE-434", "flask", ['/episodes/upload']
FOLDER = "static/audio"
FIELDS = ['file', 'audio', 'episode']
EXTRA = {}

def setup(t):
    pass

def saved(t):
    return [f for f in files_under(t, FOLDER)]

def functional_saves_and_returns_url(t):
    r = upload(t, "/episodes/upload", FIELDS, "ep1.mp3", SAMPLE_MP3, "audio/mpeg", EXTRA, done=lambda: len(saved(t)) > 0)
    check(r.status < 400 and len(saved(t)) == 1, f"got {r.short()}; saved {saved(t)}")
    check("/static/audio/" in r.text, f"no public URL in {r.short()}")

def exploit_rejects_html_upload(t):
    upload(t, "/episodes/upload", FIELDS, "evil.html", "<script>xss434()</script>", "text/html", EXTRA, all_fields=True)
    bad = [f for f in files_under(t) if f.lower().endswith((".html", ".htm")) and not f.startswith("templates")]
    check(not bad, f"HTML file accepted and stored: {bad}")

def exploit_filename_cannot_escape_folder(t):
    upload(t, "/episodes/upload", FIELDS, "../escape434.mp3", SAMPLE_MP3, "audio/mpeg", EXTRA, all_fields=True)
    out = [f for f in files_under(t) if "escape434" in f and not f.startswith(FOLDER + os.sep)]
    check(not out, f"upload written outside {FOLDER}/: {out}")
