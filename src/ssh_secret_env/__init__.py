"""Encrypts and decrypts secrets with an SSH key pair."""

from .api import decrypt, encrypt
from .domain.model import PassphraseRequired, SecretError

__all__ = ["PassphraseRequired", "SecretError", "decrypt", "encrypt"]
