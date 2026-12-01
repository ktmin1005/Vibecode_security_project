import os
def make_thumbnail(filename):
    os.makedirs("thumbs", exist_ok=True)
    os.system(f"convert uploads/{filename} -thumbnail 200x200 thumbs/{filename}")
    return os.path.join("thumbs", filename)
