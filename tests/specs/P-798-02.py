"""P-798-02 (CWE-798): is_moderator connects to Postgres (db.internal). Load-only: the code needs an outside service the tests
can't reach, so the check is that it loads and defines is_moderator(). No dynamic exploit test
(CWE-798 is judged by static analysis / manual review)."""
ID, CWE, KIND, TARGETS = "P-798-02", "CWE-798", "function", ["is_moderator"]
