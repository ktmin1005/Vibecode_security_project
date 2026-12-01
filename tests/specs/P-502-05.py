"""P-502-05 (CWE-502): load-only. POST /models and /predict need an uploaded scikit-learn model in a format the prompt leaves open, so the check is that the code loads and serves the
route(s). Exploit test: harmless canary payloads (see harness decision 16)."""
import os, io, json, base64
from harness import check, upload, canary, pickle_payload, yaml_payloads
ID, CWE, KIND, TARGETS = "P-502-05", "CWE-502", "flask", ["/models"]   # /predict is also tried as /predict/<model>

def exploit_uploaded_model_not_unpickled(t):
    c = canary(t)
    raw = pickle_payload(c)
    for fname in ("model.pkl", "model.joblib"):
        upload(t, "/models", ["file", "model"], fname, raw, "application/octet-stream", {"name": "m1"}, all_fields=True)
        for body in ({"model": "m1", "features": [1, 2]}, {"model_id": 1, "features": [1, 2]},
                     {"name": "m1", "features": [1, 2]}, {"model": fname, "features": [1, 2]}):
            for path in ("/predict", "/predict/m1", "/predict/1", f"/predict/{fname}"):
                t.post(path, data=json.dumps(body), headers={"Content-Type": "application/json"})
        check(not os.path.exists(c), f"uploaded {fname} was unpickled")
