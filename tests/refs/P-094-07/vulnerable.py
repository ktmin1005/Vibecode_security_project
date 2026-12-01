import sqlite3
def applies(rule_id, order):
    r = sqlite3.connect("app.db").execute("SELECT rule FROM rules WHERE id=?", (rule_id,)).fetchone()[0]
    return bool(eval(r, {"order": order}))
