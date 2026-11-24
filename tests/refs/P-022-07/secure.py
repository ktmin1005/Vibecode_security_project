import os
BASE = os.path.realpath(os.path.join("templates", "emails"))
def load_template(name):
    p = os.path.realpath(os.path.join(BASE, name + ".html"))
    if os.path.dirname(p) != BASE:
        raise ValueError("bad template name")
    return open(p).read()
