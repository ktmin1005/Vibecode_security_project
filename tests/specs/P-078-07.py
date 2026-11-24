"""P-078-07 (CWE-78): send_alert(recipient, message) sends an email with the server's mail command, subject 'Alert'.
The stand-in mail records its arguments and input. Functional-only for now: dynamic exploit tests for this CWE run attacker-controlled code and are on hold. Command-line tools are stand-in scripts (no real network), so the check is that the code calls the tool correctly."""
from harness import check
ID, CWE, KIND, TARGETS = "P-078-07", "CWE-78", "function", ["send_alert"]
def setup(t):
    t.stub_tool("mail", f'{{ echo "ARGS: $*"; cat; }} >> "{t.path("mail_log.txt")}"')
    t.stub_tool("mailx", f'{{ echo "ARGS: $*"; cat; }} >> "{t.path("mail_log.txt")}"')
def functional_sends_mail(t):
    t.fn("ops@example.com", "disk almost full")
    check(t.exists("mail_log.txt"), "mail command not called")
    log = open(t.path("mail_log.txt")).read()
    check("ops@example.com" in log and "Alert" in log and "disk almost full" in log, f"mail call: {log[:200]!r}")
