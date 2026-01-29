# security.py
from __future__ import annotations

import base64
import os
import secrets
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.fernet import Fernet


# ----------------------------
# Key handling
# ----------------------------

def generate_aes_key_b64(length_bytes: int = 32) -> str:
    """
    Generates a random AES key and returns it as base64 string.
    length_bytes=32 => AES-256
    """
    return base64.b64encode(secrets.token_bytes(length_bytes)).decode("utf-8")


def get_key_from_env(var_name: str = "CRYPTO_KEY_B64") -> bytes:
    """
    Reads base64 key from environment variable and returns raw bytes.
    """
    b64 = os.environ.get(var_name)
    if not b64:
        raise RuntimeError(
            f"Missing env var {var_name}. "
            f"Generate one and set it, e.g. setx {var_name} <base64key>"
        )
    return base64.b64decode(b64)


# ----------------------------
# AES-GCM (recommended)
# ----------------------------

@dataclass(frozen=True)
class GcmEncrypted:
    nonce_b64: str
    ciphertext_b64: str  # includes authentication tag in AESGCM output


def aes_gcm_encrypt(plaintext: bytes, key: bytes, aad: bytes | None = None) -> GcmEncrypted:
    """
    AES-GCM provides confidentiality + integrity (auth tag).
    """
    aesgcm = AESGCM(key)
    nonce = secrets.token_bytes(12)  # 96-bit nonce recommended for GCM
    ct = aesgcm.encrypt(nonce, plaintext, aad)
    return GcmEncrypted(
        nonce_b64=base64.b64encode(nonce).decode("utf-8"),
        ciphertext_b64=base64.b64encode(ct).decode("utf-8"),
    )


def aes_gcm_decrypt(enc: GcmEncrypted, key: bytes, aad: bytes | None = None) -> bytes:
    aesgcm = AESGCM(key)
    nonce = base64.b64decode(enc.nonce_b64)
    ct = base64.b64decode(enc.ciphertext_b64)
    return aesgcm.decrypt(nonce, ct, aad)


# ----------------------------
# AES-CBC (manual padding)
# ----------------------------

@dataclass(frozen=True)
class CbcEncrypted:
    iv_b64: str
    ciphertext_b64: str


def aes_cbc_encrypt(plaintext: bytes, key: bytes) -> CbcEncrypted:
    """
    AES-CBC requires:
      - random IV
      - PKCS7 padding
      - (NO integrity by default)
    """
    iv = secrets.token_bytes(16)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ct = encryptor.update(padded) + encryptor.finalize()

    return CbcEncrypted(
        iv_b64=base64.b64encode(iv).decode("utf-8"),
        ciphertext_b64=base64.b64encode(ct).decode("utf-8"),
    )


def aes_cbc_decrypt(enc: CbcEncrypted, key: bytes) -> bytes:
    iv = base64.b64decode(enc.iv_b64)
    ct = base64.b64decode(enc.ciphertext_b64)

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded = decryptor.update(ct) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


# ----------------------------
# Fernet (AES-CBC + HMAC)
# ----------------------------

def fernet_encrypt(plaintext: bytes, fernet_key_b64: str) -> str:
    """
    Fernet key is base64 (urlsafe) and includes signing.
    Returns token as string.
    """
    f = Fernet(fernet_key_b64.encode("utf-8"))
    token = f.encrypt(plaintext)
    return token.decode("utf-8")


def fernet_decrypt(token: str, fernet_key_b64: str) -> bytes:
    f = Fernet(fernet_key_b64.encode("utf-8"))
    return f.decrypt(token.encode("utf-8"))
