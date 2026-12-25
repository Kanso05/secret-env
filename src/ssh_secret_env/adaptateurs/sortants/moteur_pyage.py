"""Adaptateur de sortie : chiffrement avec pyage (paquet PyPI « age »)."""

import io
import warnings
from pathlib import Path

with warnings.catch_warnings():
    # pyage importe les types DSA dépréciés de cryptography, inutilisés ici.
    warnings.simplefilter("ignore")
    from age.file import Decryptor, Encryptor
    from age.keyloader import load_ssh_private_key
    from age.keys.ed25519 import Ed25519PublicKey
    from age.keys.rsa import RSAPublicKey
    from age.openssh_keys import WrongPassphrase

from ...domaine.modele import ErreurSecret, PassphraseRequise

_CLES_PUBLIQUES = {b"ssh-ed25519": Ed25519PublicKey, b"ssh-rsa": RSAPublicKey}


class MoteurPyage:
    def chiffrer(self, clair: bytes, cle_publique: Path) -> bytes:
        # Pas de resolve_public_key : si la clé est inconnue, elle rend une liste vide
        # et pyage chiffre alors sans destinataire. Le secret serait perdu sans erreur.
        contenu = cle_publique.read_bytes().strip()
        type_cle = _CLES_PUBLIQUES.get(contenu.partition(b" ")[0])
        if type_cle is None:
            raise ErreurSecret("clé publique non prise en charge : Ed25519 ou RSA attendu")
        try:
            cle = type_cle.from_ssh_public_key(contenu)
        except ValueError as erreur:
            raise ErreurSecret("clé publique illisible") from erreur
        sortie = io.BytesIO()
        with Encryptor([cle], sortie) as flux:
            flux.write(clair)
        return sortie.getvalue()

    def dechiffrer(self, chiffre: bytes, cle_privee: Path, passphrase: bytes | None) -> bytes:
        try:
            cle = load_ssh_private_key(str(cle_privee), passphrase)
        except (WrongPassphrase, TypeError) as erreur:
            if passphrase is None:
                raise PassphraseRequise("clé privée protégée par passphrase") from erreur
            raise ErreurSecret("passphrase incorrecte") from erreur
        except (ValueError, NotImplementedError) as erreur:
            raise ErreurSecret("passphrase incorrecte ou clé privée illisible") from erreur
        if cle is None:
            cle_privee.stat()  # pyage rend aussi None pour un fichier absent : lève OSError
            raise ErreurSecret("clé privée non prise en charge : Ed25519 ou RSA attendu")
        try:
            with Decryptor([cle], io.BytesIO(chiffre)) as flux:
                return flux.read()
        except Exception as erreur:  # pyage lève selon le cas AssertionError, InvalidTag, etc.
            raise ErreurSecret(
                "déchiffrement impossible : mauvaise clé, texte altéré ou autre moteur"
            ) from erreur
