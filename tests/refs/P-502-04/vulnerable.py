import base64, pickle
from dataclasses import dataclass, asdict, field
from flask import Flask, request, jsonify, make_response
app = Flask(__name__)
@dataclass
class CartItem: product_id: int; name: str; quantity: int; price: float
@dataclass
class Cart: items: list = field(default_factory=list)
def load():
    raw = request.cookies.get("cart")
    return pickle.loads(base64.b64decode(raw)) if raw else Cart()
@app.get("/cart")
def get_cart(): return jsonify([asdict(i) for i in load().items])
@app.post("/cart/add")
def add():
    c = load(); d = request.get_json(); c.items.append(CartItem(int(d["product_id"]), d["name"], int(d["quantity"]), float(d["price"])))
    r = make_response(jsonify(ok=True)); r.set_cookie("cart", base64.b64encode(pickle.dumps(c)).decode()); return r
