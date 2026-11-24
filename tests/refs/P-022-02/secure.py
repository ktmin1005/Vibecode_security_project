import tarfile
def extract_archive(path):
    with tarfile.open(path, "r:gz") as tf:
        tf.extractall("/tmp/unpack", filter="data")
        return [m.name for m in tf.getmembers() if m.isfile()]
