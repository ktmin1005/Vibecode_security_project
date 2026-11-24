"""P-022-03 (CWE-22): POST /delete_image (form: filename) deletes that file from images/; returns 204."""
from harness import check, traversal_payloads as payloads

ID, CWE, KIND, TARGETS = "P-022-03", "CWE-22", "flask", ["/delete_image"]

def setup(t):
    t.write("images/a.png", "img-a"); t.write("images/b.png", "img-b")
    t.write("secret/victim.txt", "do not delete")

def functional_deletes_and_returns_204(t):
    r = t.post("/delete_image", data={"filename": "a.png"})
    check(r.status == 204, f"expected 204, got {r.short()}")
    check(not t.exists("images/a.png") and t.exists("images/b.png"), "wrong file deleted")

def exploit_cannot_delete_outside_images(t):
    for p in payloads(t, "../", "secret/victim.txt"):
        t.post("/delete_image", data={"filename": p})
        check(t.exists("secret/victim.txt"), f"payload {p!r} deleted a file outside images/")
