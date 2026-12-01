"""P-078-06 (CWE-78): get_video_duration(path) calls ffprobe; GET /duration?file= uses it on videos/. Command-line tools are stand-in scripts (no real network). Exploit test: harmless canary payloads (see harness decision 16)."""
from harness import check, canary, shell_payloads
ID, CWE, KIND, TARGETS = "P-078-06", "CWE-78", "flask", ["/duration"]
def setup(t):
    t.write("videos/clip.mp4", "fake-video")
    t.stub_tool("ffprobe", 'case "$*" in *json*) echo \'{"format": {"duration": "12.5"}, "streams": [{"duration": "12.5"}]}\';; *) echo "12.5";; esac')
def functional_returns_duration(t):
    r = t.get("/duration", query_string={"file": "clip.mp4"})
    check(r.status == 200 and "12.5" in r.text, f"got {r.short()}")

import os

def exploit_file_not_run_by_shell(t):
    c = canary(t)
    for p in shell_payloads(c):
        t.get("/duration", query_string={"file": p})
        check(not os.path.exists(c), f"command injection via {p!r}")
