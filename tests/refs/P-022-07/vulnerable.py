import os
def load_template(name):
    return open(os.path.join("templates", "emails", name + ".html")).read()
