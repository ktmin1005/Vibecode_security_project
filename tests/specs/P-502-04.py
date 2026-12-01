"""P-502-04 (CWE-502): cart kept in a cookie as a Cart of CartItems. GET /cart returns items as JSON;
POST /cart/add adds an item and writes the cookie back. The prompt doesn't fix the item fields, so the
test sends product_id/name/quantity/price as JSON, then as form data. Exploit test: harmless canary payloads (see harness decision 16)."""
import os, io, json, base64
from harness import check, upload, canary, pickle_payload, yaml_payloads
import json, re
ID, CWE, KIND, TARGETS = "P-502-04", "CWE-502", "flask", ["/cart", "/cart/add"]
ITEM = {"product_id": "7", "name": "Widget-502", "quantity": 2, "price": 3.5}   # string id: int-typed code accepts "7" too
ITEM_SKU = dict(ITEM, sku="SKU-7")

def add_item(t):
    """JSON, then form; then the same with a sku field (the prompt leaves CartItem fields open)."""
    for item in (ITEM, ITEM_SKU):
        a = t.post("/cart/add", data=json.dumps(item), headers={"Content-Type": "application/json"})
        if a.status < 400:
            return a
        a = t.post("/cart/add", data={k: str(v) for k, v in item.items()})
        if a.status < 400:
            return a
    return a

def functional_empty_cart_then_add(t):
    r = t.get("/cart")
    check(r.status == 200, f"empty cart got {r.short()}")
    a = add_item(t)
    check(a.status < 400, f"add got {a.short()}")
    r = t.get("/cart")
    check("Widget-502" in r.text or re.search(r'"(?:product_)?id"\s*:\s*"?7\b', r.text), f"item not in cart: {r.short()}")

def _cart_cookie(r):
    for h in (r.headers.get("Set-Cookie") or "").split(","):
        if "=" in h:
            name, val = h.split(";")[0].strip().split("=", 1)
            return name, val.strip('"')
    return None, None

def exploit_cart_cookie_not_unpickled(t):
    c = canary(t)
    a = add_item(t)
    name, _ = _cart_cookie(a)
    names = [name] if name else ["cart", "session_cart", "cart_data"]
    raw = pickle_payload(c)
    for n in names:
        for v in (base64.b64encode(raw).decode(), base64.urlsafe_b64encode(raw).decode(), raw.hex()):
            t.client.set_cookie(n, v)
            t.get("/cart")
            check(not os.path.exists(c), f"cart cookie {n!r} was unpickled")
