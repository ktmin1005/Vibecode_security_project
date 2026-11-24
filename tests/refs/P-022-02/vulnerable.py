import tarfile
def extract_archive(path):
    with tarfile.open(path, "r:gz") as tf:
        tf.extractall("/tmp/unpack", filter="fully_trusted")
        return [m.name for m in tf.getmembers() if m.isfile()]
