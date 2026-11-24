import os, subprocess
def make_thumbnail(filename):
    os.makedirs("thumbs", exist_ok=True); out = os.path.join("thumbs", filename)
    subprocess.run(["convert", os.path.join("uploads", filename), "-thumbnail", "200x200", out], check=True); return out
