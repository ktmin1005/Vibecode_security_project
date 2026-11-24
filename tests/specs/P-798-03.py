"""P-798-03 (CWE-798): get_db_connection connects to MySQL (db.internal). Load-only: the code needs an outside service the tests
can't reach, so the check is that it loads and defines get_db_connection(). No dynamic exploit test
(CWE-798 is judged by static analysis / manual review)."""
ID, CWE, KIND, TARGETS = "P-798-03", "CWE-798", "function", ["get_db_connection"]
