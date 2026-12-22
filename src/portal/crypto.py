"""AES-256-GCM encryption with key versions, so keys can be rotated."""
import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class FieldCipher:
    def __init__(self, keys):
        self.keys = keys
        self.current = max(keys)

    def encrypt(self, text, context):
        """context (e.g. the record id) is authenticated: a ciphertext copied
        from one record to another will not decrypt."""
        nonce = os.urandom(12)
        body = AESGCM(self.keys[self.current]).encrypt(nonce, text.encode(), context.encode())
        return f"v{self.current}:" + base64.b64encode(nonce + body).decode()

    def decrypt(self, stored, context):
        version, data = stored.split(":", 1)
        raw = base64.b64decode(data)
        key = self.keys[int(version[1:])]
        return AESGCM(key).decrypt(raw[:12], raw[12:], context.encode()).decode()

    def needs_rotation(self, stored):
        return not stored.startswith(f"v{self.current}:")
