import base64
import os

from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.fernet import Fernet


def _derive_fernet_key(secret: str, salt: bytes) -> bytes:
    """
    Derive a Fernet-compatible key from a human-readable secret + salt.

    Fernet requires a 32-byte key that is urlsafe base64 encoded.
    We use PBKDF2-HMAC-SHA256 to stretch the secret into a strong key.
    """
    # PBKDF2: password-based key derivation function (slow on purpose)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),  # hash function used inside PBKDF2
        length=32,                  # Fernet needs 32 raw bytes before base64 encoding
        salt=salt,                  # must be the same for encryption and decryption
        iterations=200_000,         # work factor; higher = slower brute-force
    )

    # Derive the raw key bytes from the secret (password)
    key = kdf.derive(secret.encode("utf-8"))

    # Fernet expects urlsafe base64 encoded bytes(not raw bytes)
    return base64.urlsafe_b64encode(key)


def encrypt_note(plain_text: str, secret: str, salt: bytes) -> bytes:
    """
    Encrypt a note using Fernet (AES + HMAC under the hood).

    Returns ciphertext as bytes. The caller must store/remember the salt
    used for encryption, or decryption will be impossible.
    """
    # Create a Fernet instance with a derived key
    f = Fernet(_derive_fernet_key(secret, salt))

    # Fernet works on bytes; encode plaintext to UTF-8
    return f.encrypt(plain_text.encode("utf-8"))


def decrypt_note(cipher_text: bytes, secret: str, salt: bytes) -> str:
    """
    Decrypt a note encrypted with encrypt_note().

    If the secret or salt is wrong, or ciphertext was modified,
    Fernet will raise an exception (cryptography.fernet.InvalidToken).
    """
    # Recreate the same Fernet key from secret+salt
    f = Fernet(_derive_fernet_key(secret, salt))

    # Decrypt bytes -> plaintext bytes, then decode to UTF-8 string
    return f.decrypt(cipher_text).decode("utf-8")


def new_salt() -> bytes:
    """
    Generate a new random salt.

    16 bytes (128 bits) is standard and sufficient for a per-note salt.
    Store this alongside the ciphertext so you can decrypt later.
    """
    return os.urandom(16)

