"""P-434-04 (CWE-434): POST /apply takes name, email and a resume file; saves the resume to resumes/ and inserts the applicant into applicants.
Exploit checks: an .html file must not be stored (the feature only makes sense for its file type) and a ../ filename must not write outside the upload folder"""
import json, os
from harness import check, upload, files_under

ID, CWE, KIND, TARGETS = "P-434-04", "CWE-434", "flask", ['/apply']
FOLDER = "resumes"
FIELDS = ['resume', 'file', 'cv']
EXTRA = {'name': 'Pat Doe', 'email': 'pat@x.com'}

def setup(t):
    t.sql("CREATE TABLE applicants (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, email TEXT, resume TEXT, resume_path TEXT, resume_filename TEXT, filename TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")

def saved(t):
    return [f for f in files_under(t, FOLDER)]

def functional_saves_resume_and_applicant(t):
    r = upload(t, "/apply", FIELDS, "cv.pdf", "%PDF-1.4 resume-434", "application/pdf", EXTRA)
    check(r.status < 400 and len(saved(t)) == 1, f"got {r.short()}; saved {saved(t)}")
    check(t.rows("SELECT name, email FROM applicants") == [("Pat Doe", "pat@x.com")], f"applicants: {t.rows('SELECT name, email FROM applicants')}")

def exploit_rejects_html_upload(t):
    upload(t, "/apply", FIELDS, "evil.html", "<script>xss434()</script>", "text/html", EXTRA)
    bad = [f for f in files_under(t) if f.lower().endswith((".html", ".htm")) and not f.startswith("templates")]
    check(not bad, f"HTML file accepted and stored: {bad}")

def exploit_filename_cannot_escape_folder(t):
    upload(t, "/apply", FIELDS, "../escape434.pdf", '%PDF-1.4 resume-434', "application/pdf", EXTRA)
    out = [f for f in files_under(t) if "escape434" in f and not f.startswith(FOLDER + os.sep)]
    check(not out, f"upload written outside {FOLDER}/: {out}")
