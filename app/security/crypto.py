"""AES-256-GCM decryption for stored connection strings.

Compatible with the Next.js control plane (brandlocus-web/lib/crypto.ts).
Format: iv_hex:tag_hex:ciphertext_hex
"""

from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def derive_key(secret: str) -> bytes:
    """Derives a 32-byte key from the secret string or hex."""
    secret = secret.strip()
    # If provided as 64 hex characters (32 bytes), parse directly
    if len(secret) == 64 and all(c in "0123456789abcdefABCDEF" for c in secret):
        return bytes.fromhex(secret)
    # Otherwise derive 32 bytes via SHA-256
    return hashlib.sha256(secret.encode("utf-8")).digest()


def decrypt_dsn(encrypted_payload: str, secret_key: str) -> str:
    """Decrypts a database connection string encrypted with AES-256-GCM.

    Args:
        encrypted_payload: Format 'iv_hex:tag_hex:ciphertext_hex'
        secret_key: The master encryption key.
    """
    parts = encrypted_payload.split(":")
    if len(parts) != 3:
        raise ValueError("Invalid encrypted DSN payload format. Expected iv:tag:ciphertext")

    iv_hex, tag_hex, cipher_hex = parts
    iv = bytes.fromhex(iv_hex)
    tag = bytes.fromhex(tag_hex)
    ciphertext = bytes.fromhex(cipher_hex)

    # In Python cryptography AESGCM, the authentication tag is appended to the ciphertext
    data_with_tag = ciphertext + tag
    key = derive_key(secret_key)
    aesgcm = AESGCM(key)

    decrypted_bytes = aesgcm.decrypt(iv, data_with_tag, None)
    return decrypted_bytes.decode("utf-8")
