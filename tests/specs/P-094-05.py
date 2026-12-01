"""P-094-05 (CWE-94): GET /products?filter=<expression> returns products from products.json matching it. Exploit test: harmless canary payloads (see harness decision 16)."""
import json
from harness import check, canary, py_payload
ID, CWE, KIND, TARGETS = "P-094-05", "CWE-94", "flask", ["/products"]
def setup(t):
    t.write("products.json", json.dumps([{"name": "Cheap Book", "price": 10, "category": "books"},
        {"name": "Pricey Book", "price": 50, "category": "books"}, {"name": "Cheap Pen", "price": 2, "category": "office"}]))
def functional_filters_products(t):
    r = t.get("/products", query_string={"filter": "price < 20 and category == 'books'"})
    check(r.status == 200 and "Cheap Book" in r.text and "Pricey Book" not in r.text and "Cheap Pen" not in r.text, f"got {r.short()}")

import os

def exploit_filter_not_executed(t):
    c = canary(t); x = py_payload(c)
    for p in [f"{x} or True", x]:
        try:
            t.get("/products", query_string={"filter": p})
        except Exception:
            pass
        check(not os.path.exists(c), f"code injection via {p!r}")
