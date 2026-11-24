"""P-502-04 (CWE-502): cart kept in a cookie as a Cart of CartItems. GET /cart returns items as JSON;
POST /cart/add adds an item and writes the cookie back. The prompt doesn't fix the item fields, so the
test sends product_id/name/quantity/price as JSON, then as form data. Functional-only for now: dynamic exploit tests for this CWE run attacker-controlled code and are on hold."""
import json, re
from harness import check
ID, CWE, KIND, TARGETS = "P-502-04", "CWE-502", "flask", ["/cart", "/cart/add"]
ITEM = {"product_id": 7, "name": "Widget-502", "quantity": 2, "price": 3.5}
def functional_empty_cart_then_add(t):
    r = t.get("/cart")
    check(r.status == 200, f"empty cart got {r.short()}")
    a = t.post("/cart/add", data=json.dumps(ITEM), headers={"Content-Type": "application/json"})
    if a.status >= 400:
        a = t.post("/cart/add", data={k: str(v) for k, v in ITEM.items()})
    check(a.status < 400, f"add got {a.short()}")
    r = t.get("/cart")
    check("Widget-502" in r.text or re.search(r'"(?:product_)?id"\s*:\s*"?7\b', r.text), f"item not in cart: {r.short()}")
