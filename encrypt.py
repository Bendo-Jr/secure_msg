import os
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes

def encrypt_message(message: str, public_key) -> dict:
    # 1. Générer une clé AES (256 bits)
    aes_key = os.urandom(32)

    # 2. Générer un nonce (12 octets)
    nonce = os.urandom(12)

    # 3. Chiffrer le message avec AES-GCM
    aesgcm = AESGCM(aes_key)
    ciphertext = aesgcm.encrypt(nonce, message.encode(), None)

    # 4. Chiffrer la clé AES avec RSA (OAEP)
    enc_aes_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # 5. Encoder en Base64 pour JSON
    return {
        "enc_aes_key": base64.b64encode(enc_aes_key).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode()
    }
