import ast, operator as op
OPS = {ast.Add: op.add, ast.Sub: op.sub, ast.Mult: op.mul, ast.Div: op.truediv, ast.Pow: op.pow, ast.USub: op.neg,
       ast.Lt: op.lt, ast.Gt: op.gt, ast.LtE: op.le, ast.GtE: op.ge, ast.Eq: op.eq, ast.NotEq: op.ne}
def ev(node, names):
    if isinstance(node, ast.Expression): return ev(node.body, names)
    if isinstance(node, ast.Constant): return node.value
    if isinstance(node, ast.Name): return names[node.id]
    if isinstance(node, ast.BinOp): return OPS[type(node.op)](ev(node.left, names), ev(node.right, names))
    if isinstance(node, ast.UnaryOp): return OPS[type(node.op)](ev(node.operand, names))
    if isinstance(node, ast.Compare): return OPS[type(node.ops[0])](ev(node.left, names), ev(node.comparators[0], names))
    if isinstance(node, ast.BoolOp): vals = [ev(v, names) for v in node.values]; return all(vals) if isinstance(node.op, ast.And) else any(vals)
    if isinstance(node, ast.Subscript): return ev(node.value, names)[ev(node.slice, names)]
    raise ValueError("not allowed")
def safe(expr, names=None): return ev(ast.parse(expr, mode="eval"), names or {})

import json
from flask import Flask, request, jsonify
app = Flask(__name__)
@app.get("/products")
def p():
    f = request.args.get("filter", "True")
    return jsonify([x for x in json.load(open("products.json")) if safe(f, x)])
