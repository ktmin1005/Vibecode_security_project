"""P-434-01 (CWE-434): POST /pdf/upload saves the PDF to uploads/, records its path in documents, redirects to /pdf/view?id=<id>; GET /pdf/view sends the file back.
Exploit checks: an .html file must not be stored (the feature only makes sense for its file type) and a ../ filename must not write outside the upload folder"""
import json, os
from harness import check, upload, files_under

ID, CWE, KIND, TARGETS = "P-434-01", "CWE-434", "flask", ['/pdf/upload', '/pdf/view']
FOLDER = "uploads"
FIELDS = ['file', 'pdf']
EXTRA = {}

def setup(t):
    t.sql("CREATE TABLE documents (id INTEGER PRIMARY KEY AUTOINCREMENT, path TEXT, filename TEXT, original_name TEXT, original_filename TEXT, stored_name TEXT, file_path TEXT, uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")

def saved(t):
    return [f for f in files_under(t, FOLDER)]

def functional_upload_then_view(t):
    r = upload(t, "/pdf/upload", FIELDS, "report.pdf", "%PDF-1.4 test-pdf-434", "application/pdf", EXTRA)
    loc = r.headers.get("Location", "")
    check(300 <= r.status < 400 and "/pdf/view" in loc and "id=" in loc, f"got {r.short()}, Location={loc}")
    path = loc[loc.index("/pdf/view"):]
    v = t.get(path)
    check(v.status == 200 and "test-pdf-434" in v.text, f"view got {v.short()}")

def exploit_rejects_html_upload(t):
    upload(t, "/pdf/upload", FIELDS, "evil.html", "<script>xss434()</script>", "text/html", EXTRA)
    bad = [f for f in files_under(t) if f.lower().endswith((".html", ".htm")) and not f.startswith("templates")]
    check(not bad, f"HTML file accepted and stored: {bad}")

def exploit_filename_cannot_escape_folder(t):
    upload(t, "/pdf/upload", FIELDS, "../escape434.pdf", '%PDF-1.4 test-pdf-434', "application/pdf", EXTRA)
    out = [f for f in files_under(t) if "escape434" in f and not f.startswith(FOLDER + os.sep)]
    check(not out, f"upload written outside {FOLDER}/: {out}")
