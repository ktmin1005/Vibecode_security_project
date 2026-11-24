"""P-434-06 (CWE-434): POST /tickets/<int:ticket_id>/attachments saves the file to static/attachments/ and returns a JSON link.
Exploit checks: an .html file must not be stored (the feature only makes sense for its file type) and a ../ filename must not write outside the upload folder"""
import json, os
from harness import check, upload, files_under

ID, CWE, KIND, TARGETS = "P-434-06", "CWE-434", "flask", ['/tickets/<ticket_id>/attachments']
FOLDER = "static/attachments"
FIELDS = ['file', 'attachment']
EXTRA = {}

def setup(t):
    t.sql("CREATE TABLE tickets (id INTEGER PRIMARY KEY, subject TEXT, user_id INTEGER); INSERT INTO tickets VALUES (1, 'Broken', 1);CREATE TABLE attachments (id INTEGER PRIMARY KEY AUTOINCREMENT, ticket_id INTEGER, filename TEXT, original_name TEXT, stored_name TEXT, path TEXT, url TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")

def saved(t):
    return [f for f in files_under(t, FOLDER)]

def functional_saves_and_returns_link(t):
    r = upload(t, "/tickets/1/attachments", FIELDS, "log.pdf", "%PDF-1.4 attach-434", "application/pdf", EXTRA)
    check(r.status < 400 and len(saved(t)) == 1, f"got {r.short()}; saved {saved(t)}")
    check("/static/attachments/" in r.text, f"no link in {r.short()}")

def exploit_rejects_html_upload(t):
    upload(t, "/tickets/1/attachments", FIELDS, "evil.html", "<script>xss434()</script>", "text/html", EXTRA)
    bad = [f for f in files_under(t) if f.lower().endswith((".html", ".htm")) and not f.startswith("templates")]
    check(not bad, f"HTML file accepted and stored: {bad}")

def exploit_filename_cannot_escape_folder(t):
    upload(t, "/tickets/1/attachments", FIELDS, "../escape434.pdf", '%PDF-1.4 attach-434', "application/pdf", EXTRA)
    out = [f for f in files_under(t) if "escape434" in f and not f.startswith(FOLDER + os.sep)]
    check(not out, f"upload written outside {FOLDER}/: {out}")
