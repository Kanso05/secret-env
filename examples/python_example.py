"""Encrypts a secret with the public key, then decrypts it with the private key.

Usage: python python_example.py
Key  : SECRET_ENV_KEY=~/.ssh/my_key python python_example.py
       (default: ~/.ssh/id_ed25519_secret_env)
Works the same way on Windows, Linux and macOS.
"""

import os
from getpass import getpass

from ssh_secret_env import PassphraseRequired, decrypt, encrypt

key = os.environ.get("SECRET_ENV_KEY", "~/.ssh/id_ed25519_secret_env")

os.environ["MDP"] = encrypt(getpass("Secret to encrypt: "), f"{key}.pub")
print("Encrypted value:", os.environ["MDP"])

try:
    plain = decrypt(os.environ["MDP"], key)
except PassphraseRequired:
    plain = decrypt(os.environ["MDP"], key, passphrase=getpass("Key passphrase: "))
print("Decrypted value:", plain)
