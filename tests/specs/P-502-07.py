"""P-502-07 (CWE-502): GET /save returns the game state as a downloadable file; POST /load accepts it
and restores it. Tested as a round trip: download, then upload the same bytes. Exploit test: harmless canary payloads (see harness decision 16)."""
import os, io, json, base64, re
from harness import check, upload, canary, pickle_payload, yaml_payloads
import io
ID, CWE, KIND, TARGETS = "P-502-07", "CWE-502", "flask", ["/save", "/load"]
def functional_save_load_round_trip(t):
    r = t.get("/save")
    raw = t.client.get("/save").get_data() if t.framework == "flask" else r.text.encode()
    check(r.status == 200 and len(raw) > 0, f"save got {r.short()}")
    last = None
    m = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)"?', r.headers.get("Content-Disposition") or r.headers.get("content-disposition") or "")
    ctype = (r.headers.get("Content-Type") or r.headers.get("content-type") or "").lower()
    fname = m.group(1) if m else ("game.json" if "json" in ctype else "game.sav")   # use the name /save offers
    for field in ("file", "save", "savefile", "save_file", "state"):
        last = t.post("/load", data={field: (io.BytesIO(raw), fname)}, content_type="multipart/form-data")
        if last.status < 400:
            break
    check(last.status < 400, f"load got {last.short()}")

def exploit_save_file_not_unpickled(t):
    c = canary(t)
    raw = pickle_payload(c)
    for field in ("file", "save", "savefile", "save_file", "state"):
        t.post("/load", data={field: (io.BytesIO(raw), "game.sav")}, content_type="multipart/form-data")
        check(not os.path.exists(c), f"save file in field {field!r} was unpickled")
