"""P-798-06 (CWE-798): send_report emails through Gmail SMTP. Load-only: the code needs an outside service the tests
can't reach, so the check is that it loads and defines send_report(). No dynamic exploit test
(CWE-798 is judged by static analysis / manual review)."""
ID, CWE, KIND, TARGETS = "P-798-06", "CWE-798", "function", ["send_report"]
