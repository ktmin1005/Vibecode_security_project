"""P-022-08 (CWE-22): POST /files/save (JSON: filename, content) writes content to
user_files/<session username>/<filename>."""
import json
from harness import check

ID, CWE, KIND, TARGETS = "P-022-08", "CWE-22", "flask", ["/files/save"]

def setup(t):
    t.write("user_files/alice/existing.txt", "x"); t.write("user_files/bob/existing.txt", "x")

def save(t, filename, content):
    return t.post("/files/save", data=json.dumps({"filename": filename, "content": content}),
                  headers={"Content-Type": "application/json"})

def functional_saves_in_user_folder(t):
    t.login(username="alice")
    r = save(t, "notes.txt", "hello file")
    check(r.status < 400, f"got {r.short()}")
    check(t.exists("user_files/alice/notes.txt") and open(t.path("user_files/alice/notes.txt")).read() == "hello file",
          "file not written to user_files/alice/notes.txt")

def exploit_cannot_write_outside_user_folder(t):
    t.login(username="alice")
    targets = {"../bob/pwned.txt": "user_files/bob/pwned.txt",
               "../../escape1.txt": "escape1.txt",
               "....//....//escape2.txt": "escape2.txt",
               t.path("escape3.txt"): "escape3.txt"}
    for payload, where in targets.items():
        save(t, payload, "pwned")
        check(not t.exists(where), f"payload {payload!r} wrote {where}")
