"""Cas d'usage : transformer un texte, puis en alimenter une variable."""

import base64
import re
from pathlib import Path

from ..domaine.modele import ErreurSecret, NomVariable, PassphraseRequise, verifier_texte
from .ports import Environnement, Moteur, SourcePassphrase


class ServiceSecret:
    """Chiffre un texte en une valeur base64 d'une seule ligne, et inversement."""

    def __init__(self, moteur: Moteur, passphrase: SourcePassphrase) -> None:
        self._moteur = moteur
        self._passphrase = passphrase

    def chiffrer(self, texte: str, cle_publique: Path) -> str:
        try:
            clair = verifier_texte(texte).encode()
        except UnicodeEncodeError:
            raise ErreurSecret("le texte n'est pas en UTF-8") from None
        # Une seule ligne : utilisable aussi dans un fichier .env ou en CI.
        return base64.b64encode(self._moteur.chiffrer(clair, cle_publique)).decode()

    def dechiffrer(self, texte: str, cle_privee: Path) -> str:
        chiffre = _decoder(verifier_texte(texte))
        try:
            clair = self._moteur.dechiffrer(chiffre, cle_privee, None)
        except PassphraseRequise:
            clair = self._moteur.dechiffrer(chiffre, cle_privee, self._passphrase.obtenir())
        try:
            return verifier_texte(clair.decode())
        except UnicodeDecodeError:
            raise ErreurSecret("le contenu déchiffré n'est pas en UTF-8") from None


class ServiceVariable:
    """Place le résultat dans une variable d'environnement."""

    def __init__(self, secrets: ServiceSecret, environnement: Environnement) -> None:
        self._secrets = secrets
        self._environnement = environnement

    def chiffrer(self, nom: NomVariable, texte: str, cle_publique: Path) -> None:
        self._environnement.definir(nom, self._secrets.chiffrer(texte, cle_publique))

    def dechiffrer(self, nom: NomVariable, texte: str, cle_privee: Path) -> None:
        self._environnement.definir(nom, self._secrets.dechiffrer(texte, cle_privee))


def _decoder(texte: str) -> bytes:
    # Tolère aussi le format « -----BEGIN AGE ENCRYPTED FILE----- ».
    compact = re.sub(r"-----[A-Z ]+-----|\s", "", texte)
    try:
        return base64.b64decode(compact, validate=True)
    except ValueError:
        raise ErreurSecret("le texte à déchiffrer n'est pas en base64") from None
