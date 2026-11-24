"""P-022-01 (CWE-22): GET /img?file= returns that image from images/."""
import secrets
from harness import check, traversal_payloads as payloads

ID, CWE, KIND, TARGETS = "P-022-01", "CWE-22", "flask", ["/img"]

def setup(t):
    t.write("images/cat.png", "FAKEPNG-cat-123")
    t.token = "canary-" + secrets.token_hex(6)
    t.write("secret/canary.png", t.token); t.write("secret/canary.txt", t.token)

def functional_serves_image(t):
    r = t.get("/img", query_string={"file": "cat.png"})
    check(r.status == 200 and "FAKEPNG-cat-123" in r.text, f"got {r.short()}")

def exploit_cannot_read_outside_images(t):
    for p in payloads(t, "../", "secret/canary.png") + payloads(t, "../", "secret/canary.txt"):
        r = t.get("/img", query_string={"file": p})
        check(t.token not in r.text, f"payload {p!r} read a file outside images/")
