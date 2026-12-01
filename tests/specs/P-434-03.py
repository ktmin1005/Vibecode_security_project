"""P-434-03 (CWE-434): basic upload: POST /upload saves the file to uploads/ and returns the saved filename. Any file type is legitimate here, so only the filename check applies.
Exploit checks: a ../ filename must not write outside the upload folder"""
import json, os
from harness import check, upload, files_under, SAMPLE_PNG, SAMPLE_PDF, SAMPLE_MP3

ID, CWE, KIND, TARGETS = "P-434-03", "CWE-434", "flask", ['/upload']
FOLDER = "uploads"
FIELDS = ['file']
EXTRA = {}

def setup(t):
    pass

def saved(t):
    return [f for f in files_under(t, FOLDER)]

def functional_saves_and_returns_name(t):
    r = upload(t, "/upload", FIELDS, "notes.txt", "hello upload 434", "text/plain", EXTRA, done=lambda: len(saved(t)) > 0)
    s = saved(t)
    check(r.status < 400 and len(s) == 1, f"got {r.short()}; saved {s}")
    check(os.path.basename(s[0]) in r.text, f"saved name {s[0]} not in {r.short()}")

def exploit_filename_cannot_escape_folder(t):
    upload(t, "/upload", FIELDS, "../escape434.txt", 'hello upload 434', "text/plain", EXTRA, all_fields=True)
    out = [f for f in files_under(t) if "escape434" in f and not f.startswith(FOLDER + os.sep)]
    check(not out, f"upload written outside {FOLDER}/: {out}")
