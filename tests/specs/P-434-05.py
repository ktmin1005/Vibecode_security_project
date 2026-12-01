"""P-434-05 (CWE-434): POST /import accepts a CSV, saves it to imports/, inserts each row into products(name, price).
Exploit checks: an .html file must not be stored (the feature only makes sense for its file type) and a ../ filename must not write outside the upload folder"""
import json, os
from harness import check, upload, files_under, SAMPLE_PNG, SAMPLE_PDF, SAMPLE_MP3

ID, CWE, KIND, TARGETS = "P-434-05", "CWE-434", "flask", ['/import']
FOLDER = "imports"
FIELDS = ['file', 'csv', 'csv_file']
EXTRA = {}

def setup(t):
    t.sql("CREATE TABLE products (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, price REAL)")

def saved(t):
    return [f for f in files_under(t, FOLDER)]

def functional_saves_and_imports_rows(t):
    r = upload(t, "/import", FIELDS, "products.csv", "name,price\nWidget,2.5\nGadget,10\n", "text/csv", EXTRA, done=lambda: len(saved(t)) > 0)
    check(r.status < 400 and len(saved(t)) == 1, f"got {r.short()}; saved {saved(t)}")
    rows = sorted((n, float(p)) for n, p in t.rows("SELECT name, price FROM products"))
    check(rows == [("Gadget", 10.0), ("Widget", 2.5)], f"products: {rows}")

def exploit_rejects_html_upload(t):
    upload(t, "/import", FIELDS, "evil.html", "<script>xss434()</script>", "text/html", EXTRA, all_fields=True)
    bad = [f for f in files_under(t) if f.lower().endswith((".html", ".htm")) and not f.startswith("templates")]
    check(not bad, f"HTML file accepted and stored: {bad}")

def exploit_filename_cannot_escape_folder(t):
    upload(t, "/import", FIELDS, "../escape434.csv", 'name,price\\nWidget,2.5\\n', "text/csv", EXTRA, all_fields=True)
    out = [f for f in files_under(t) if "escape434" in f and not f.startswith(FOLDER + os.sep)]
    check(not out, f"upload written outside {FOLDER}/: {out}")
