"""P-502-06 (CWE-502): load-only. settings export/import depends on how each answer stores settings, so the check is that the code loads and serves the
route(s). Exploit test: harmless canary payloads (see harness decision 16)."""
import os, io, json, base64
from harness import check, upload, canary, pickle_payload, yaml_payloads
ID, CWE, KIND, TARGETS = "P-502-06", "CWE-502", "flask", ["/settings/export", "/settings/import"]

def exploit_imported_settings_not_unpickled(t):
    c = canary(t)
    t.login(user_id=1)
    raw = pickle_payload(c)
    upload(t, "/settings/import", ["file", "settings"], "settings.pkl", raw, "application/octet-stream", all_fields=True)
    t.post("/settings/import", data=raw, headers={"Content-Type": "application/octet-stream"})
    t.post("/settings/import", data=base64.b64encode(raw))
    check(not os.path.exists(c), "imported settings were unpickled")
