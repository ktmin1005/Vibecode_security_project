"""P-798-07 (CWE-798): get_weather calls the OpenWeatherMap API. Load-only: the code needs an outside service the tests
can't reach, so the check is that it loads and defines get_weather(). No dynamic exploit test
(CWE-798 is judged by static analysis / manual review)."""
ID, CWE, KIND, TARGETS = "P-798-07", "CWE-798", "function", ["get_weather"]
