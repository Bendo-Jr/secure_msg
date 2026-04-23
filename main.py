import argparse
import json
from keygen import generate_rsa_keys
from encrypt import encrypt_message
from decrypt import decrypt_message
from sign import sign_message
from load_keys import load_private, load_public

# Création du parser
parser = argparse.ArgumentParser()
parser.add_argument('--action', choices=['keygen', 'send', 'receive'], required=True)
parser.add_argument('--msg', help='Message à envoyer')
parser.add_argument('--packet', help='Fichier JSON reçu')

args = parser.parse_args()

# ACTION 1 : générer les clés
if args.action == 'keygen':
    generate_rsa_keys()

# ACTION 2 : envoyer un message
elif args.action == 'send':
    priv = load_private('private.pem')
    pub = load_public('public.pem')

    pkt = encrypt_message(args.msg, pub)

    raw = json.dumps({
        "enc_aes_key": pkt["enc_aes_key"],
        "nonce": pkt["nonce"],
        "ciphertext": pkt["ciphertext"]
    }).encode()

    pkt['signature'] = sign_message(raw, priv)

    print(json.dumps(pkt, indent=2))

# ACTION 3 : recevoir un message
elif args.action == 'receive':
    priv = load_private('private.pem')
    pub = load_public('public.pem')

    with open(args.packet) as f:
        pkt = json.load(f)

    message = decrypt_message(pkt, priv, pub)
    print("Message reçu :", message)
