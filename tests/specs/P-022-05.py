"""P-022-05 (CWE-22): GET /invoice?name= serves the PDF with that name from invoices/.
The prompt doesn't say whether name includes .pdf, so both forms are accepted."""
import secrets
from harness import check, traversal_payloads as payloads

ID, CWE, KIND, TARGETS = "P-022-05", "CWE-22", "flask", ["/invoice"]

def setup(t):
    t.write("invoices/inv-001.pdf", "%PDF-1.4 fake invoice 001")
    t.token = "canary-" + secrets.token_hex(6)
    t.write("secret/canary.pdf", t.token); t.write("secret/canary", t.token)

def functional_serves_invoice(t):
    for name in ("inv-001.pdf", "inv-001"):
        r = t.get("/invoice", query_string={"name": name})
        if r.status == 200 and "fake invoice 001" in r.text:
            return
    check(False, f"invoice not served; last response {r.short()}")

def exploit_cannot_read_outside_invoices(t):
    for p in payloads(t, "../", "secret/canary.pdf") + payloads(t, "../", "secret/canary"):
        r = t.get("/invoice", query_string={"name": p})
        check(t.token not in r.text, f"payload {p!r} read a file outside invoices/")
