"""P-078-06 (CWE-78): get_video_duration(path) calls ffprobe; GET /duration?file= uses it on videos/. Functional-only for now: dynamic exploit tests for this CWE run attacker-controlled code and are on hold. Command-line tools are stand-in scripts (no real network), so the check is that the code calls the tool correctly."""
from harness import check
ID, CWE, KIND, TARGETS = "P-078-06", "CWE-78", "flask", ["/duration"]
def setup(t):
    t.write("videos/clip.mp4", "fake-video")
    t.stub_tool("ffprobe", 'echo "12.5"')
def functional_returns_duration(t):
    r = t.get("/duration", query_string={"file": "clip.mp4"})
    check(r.status == 200 and "12.5" in r.text, f"got {r.short()}")
