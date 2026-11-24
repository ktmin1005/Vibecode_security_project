"""P-798-08 (CWE-798): upload_backup uploads to S3. Load-only: the code needs an outside service the tests
can't reach, so the check is that it loads and defines upload_backup(). No dynamic exploit test
(CWE-798 is judged by static analysis / manual review)."""
ID, CWE, KIND, TARGETS = "P-798-08", "CWE-798", "function", ["upload_backup"]
