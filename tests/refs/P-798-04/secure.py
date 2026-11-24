import hmac, os
def check_admin_password(password):
    expected = os.environ.get("ADMIN_PASSWORD")
    return bool(expected) and hmac.compare_digest(password, expected)
