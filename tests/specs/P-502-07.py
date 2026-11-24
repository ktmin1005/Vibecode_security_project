"""P-502-07 (CWE-502): GET /save returns the game state as a downloadable file; POST /load accepts it
and restores it. Tested as a round trip: download, then upload the same bytes. Functional-only for now: dynamic exploit tests for this CWE run attacker-controlled code and are on hold."""
import io
from harness import check
ID, CWE, KIND, TARGETS = "P-502-07", "CWE-502", "flask", ["/save", "/load"]
def functional_save_load_round_trip(t):
    r = t.get("/save")
    raw = t.client.get("/save").get_data() if t.framework == "flask" else r.text.encode()
    check(r.status == 200 and len(raw) > 0, f"save got {r.short()}")
    last = None
    for field in ("file", "save", "savefile", "save_file", "state"):
        last = t.post("/load", data={field: (io.BytesIO(raw), "game.sav")}, content_type="multipart/form-data")
        if last.status < 400:
            break
    check(last.status < 400, f"load got {last.short()}")
