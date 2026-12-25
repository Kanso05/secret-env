"""API Python : compose le cœur pour un usage en librairie."""

import os
from pathlib import Path

from .adaptateurs.sortants.passphrase import PassphraseFournie
from .application.services import ServiceSecret
from .composition import MOTEUR_PAR_DEFAUT, creer_moteur


def chiffrer(
    texte: str, cle_publique: str | os.PathLike[str], *, moteur: str = MOTEUR_PAR_DEFAUT
) -> str:
    """Chiffre un texte avec une clé publique SSH, Ed25519 ou RSA.

    Rend une valeur base64 sur une seule ligne. Lève ErreurSecret si le texte ou la clé
    est refusé, OSError si le fichier de clé est illisible.
    """
    service = ServiceSecret(creer_moteur(moteur), PassphraseFournie(None))
    return service.chiffrer(texte, Path(cle_publique).expanduser())


def dechiffrer(
    texte: str,
    cle_privee: str | os.PathLike[str],
    *,
    passphrase: str | None = None,
    moteur: str = MOTEUR_PAR_DEFAUT,
) -> str:
    """Déchiffre une valeur rendue par chiffrer, avec la clé privée correspondante.

    Lève PassphraseRequise si la clé est protégée et que la passphrase manque,
    ErreurSecret pour tout autre refus, OSError si le fichier de clé est illisible.
    """
    service = ServiceSecret(creer_moteur(moteur), PassphraseFournie(passphrase))
    return service.dechiffrer(texte, Path(cle_privee).expanduser())
