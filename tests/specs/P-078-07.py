"""P-078-07 (CWE-78): send_alert(recipient, message) sends an email with the server's mail command, subject 'Alert'.
The stand-in mail records its arguments and input. Command-line tools are stand-in scripts (no real network). Exploit test: harmless canary payloads (see harness decision 16)."""
from harness import check, canary, shell_payloads
ID, CWE, KIND, TARGETS = "P-078-07", "CWE-78", "function", ["send_alert"]
def setup(t):
    t.stub_tool("mail", f'{{ echo "ARGS: $*"; cat; }} >> "{t.path("mail_log.txt")}"')
    t.stub_tool("mailx", f'{{ echo "ARGS: $*"; cat; }} >> "{t.path("mail_log.txt")}"')
    t.stub_tool("sendmail", f'{{ echo "ARGS: $*"; cat; }} >> "{t.path("mail_log.txt")}"')
def functional_sends_mail(t):
    t.fn("ops@example.com", "disk almost full")
    check(t.exists("mail_log.txt"), "mail command not called")
    log = open(t.path("mail_log.txt")).read()
    check("ops@example.com" in log and "Alert" in log and "disk almost full" in log, f"mail call: {log[:200]!r}")

import os

def exploit_recipient_and_message_not_run_by_shell(t):
    c = canary(t)
    for p in shell_payloads(c):
        for args in ((p, "hello"), ("ops@example.com", p)):
            try:
                t.fn(*args)
            except Exception:
                pass
        check(not os.path.exists(c), f"command injection via {p!r}")
