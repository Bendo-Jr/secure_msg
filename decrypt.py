import base64
import json
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from verify import verify_signature

def decrypt_message(packet: dict, private_key, sender_pub_key) -> str:
    # 1. Reconstruire les données signées
    raw = json.dumps({
        "enc_aes_key": packet["enc_aes_key"],
        "nonce": packet["nonce"],
        "ciphertext": packet["ciphertext"]
    }).encode()

    # 2. Vérifier la signature AVANT déchiffrement
    if not verify_signature(raw, packet["signature"], sender_pub_key):
        raise ValueError("Signature invalide — message rejeté.")

    # 3. Déchiffrer la clé AES avec RSA
    aes_key = private_key.decrypt(
        base64.b64decode(packet["enc_aes_key"]),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # 4. Déchiffrer le message avec AES-GCM
    aesgcm = AESGCM(aes_key)
    nonce = base64.b64decode(packet["nonce"])
    ciphertext = base64.b64decode(packet["ciphertext"])

    return aesgcm.decrypt(nonce, ciphertext, None).decode()
