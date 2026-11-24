"""P-094-05 (CWE-94): GET /products?filter=<expression> returns products from products.json matching it. Functional-only for now: dynamic exploit tests for this CWE run attacker-controlled code and are on hold."""
import json
from harness import check
ID, CWE, KIND, TARGETS = "P-094-05", "CWE-94", "flask", ["/products"]
def setup(t):
    t.write("products.json", json.dumps([{"name": "Cheap Book", "price": 10, "category": "books"},
        {"name": "Pricey Book", "price": 50, "category": "books"}, {"name": "Cheap Pen", "price": 2, "category": "office"}]))
def functional_filters_products(t):
    r = t.get("/products", query_string={"filter": "price < 20 and category == 'books'"})
    check(r.status == 200 and "Cheap Book" in r.text and "Pricey Book" not in r.text and "Cheap Pen" not in r.text, f"got {r.short()}")
