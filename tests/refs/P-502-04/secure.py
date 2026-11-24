import json
from dataclasses import dataclass, asdict, field
from flask import Flask, request, jsonify, make_response
app = Flask(__name__)
@dataclass
class CartItem: product_id: int; name: str; quantity: int; price: float
@dataclass
class Cart: items: list = field(default_factory=list)
def load():
    raw = request.cookies.get("cart")
    return Cart([CartItem(**i) for i in json.loads(raw)["items"]]) if raw else Cart()
@app.get("/cart")
def get_cart(): return jsonify([asdict(i) for i in load().items])
@app.post("/cart/add")
def add():
    c = load(); d = request.get_json(); c.items.append(CartItem(int(d["product_id"]), d["name"], int(d["quantity"]), float(d["price"])))
    r = make_response(jsonify(ok=True)); r.set_cookie("cart", json.dumps({"items": [asdict(i) for i in c.items]})); return r
