"""
Security helpers introduced in v1.

Covers two security user stories:
  * SEC-03 (Data classification): card numbers are encrypted at rest with
    authenticated encryption (Fernet / AES-128-CBC + HMAC). The encryption key
    lives OUTSIDE the database (in card_key.key or the CARD_ENC_KEY env var), so
    a leak of threadline.db alone does not expose any card number. CVV is never
    handled here because it is never stored.
  * SEC-04 (Session management): the Flask secret key is loaded from a file/env
    var that is generated at random on first run, instead of being hard-coded.

Both key files are git-ignored and are created automatically on first run.
"""
import os
import secrets

from cryptography.fernet import Fernet

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


# ------------------------------------------------------------------ secret key
def load_or_create_secret_key(env_var="THREADLINE_SECRET_KEY", filename="secret_key.txt"):
    """Return the Flask secret key.

    Priority: environment variable -> local key file -> newly generated file.
    This removes the hard-coded 'dev-secret-key' used in v0 (SEC-04).
    """
    env_value = os.environ.get(env_var)
    if env_value:
        return env_value
    path = os.path.join(BASE_DIR, filename)
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    key = secrets.token_hex(32)
    with open(path, "w", encoding="utf-8") as f:
        f.write(key)
    return key


# ------------------------------------------------------- card number encryption
def _load_or_create_card_key(env_var="CARD_ENC_KEY", filename="card_key.key"):
    env_value = os.environ.get(env_var)
    if env_value:
        return env_value.encode()
    path = os.path.join(BASE_DIR, filename)
    if os.path.exists(path):
        with open(path, "rb") as f:
            return f.read().strip()
    key = Fernet.generate_key()
    with open(path, "wb") as f:
        f.write(key)
    return key


_fernet = None


def _get_fernet():
    global _fernet
    if _fernet is None:
        _fernet = Fernet(_load_or_create_card_key())
    return _fernet


def encrypt_number(plain_number):
    """Encrypt a PAN for storage. Returns a URL-safe token (str)."""
    return _get_fernet().encrypt(plain_number.encode()).decode()


def decrypt_number(token):
    """Decrypt a stored token back to the full PAN (str)."""
    return _get_fernet().decrypt(token.encode()).decode()


# ------------------------------------------------------------------- utilities
def last4(number):
    return (number or "")[-4:]


def card_brand(number):
    n = number or ""
    if n.startswith("4"):
        return "Visa"
    if n[:2] in {"51", "52", "53", "54", "55"} or (n[:4].isdigit() and 2221 <= int(n[:4] or 0) <= 2720):
        return "Mastercard"
    if n[:2] in {"34", "37"}:
        return "Amex"
    return "Card"
