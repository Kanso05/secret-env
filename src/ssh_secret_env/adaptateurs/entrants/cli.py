"""Adaptateur d'entrée : ligne de commande et entrée standard."""

import argparse
import sys
from collections.abc import Sequence
from getpass import getpass
from pathlib import Path
from typing import NoReturn

from ...application.services import ServiceVariable
from ...domaine.modele import ErreurSecret, NomVariable

EXEMPLES = """\
exemples :
  eval "$(secret-env chiffrer MDP ~/.ssh/id_ed25519.pub 'mon secret')"
  eval "$(secret-env chiffrer MDP ~/.ssh/id_ed25519.pub < secret.txt)"
  eval "$(secret-env dechiffrer MDP_CLAIR ~/.ssh/id_ed25519 "$MDP")"
"""


class _Analyseur(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise ErreurSecret(f"{message}\n{self.format_usage().rstrip()}")


def analyser(
    moteurs: Sequence[str], moteur_par_defaut: str, shells: Sequence[str], shell_par_defaut: str
) -> argparse.Namespace:
    communes = _Analyseur(add_help=False)
    communes.add_argument(
        "--moteur", choices=moteurs, default=moteur_par_defaut, help="défaut : %(default)s"
    )
    communes.add_argument(
        "--shell",
        choices=shells,
        default=shell_par_defaut,
        help="syntaxe de l'instruction produite (défaut : %(default)s)",
    )

    analyseur = _Analyseur(
        prog="secret-env",
        description="Alimente une variable d'environnement avec un texte chiffré ou déchiffré.",
        epilog=EXEMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    actions = analyseur.add_subparsers(dest="action", required=True, metavar="ACTION")
    chiffrer = actions.add_parser(
        "chiffrer", parents=[communes], help="chiffre avec une clé publique SSH"
    )
    dechiffrer = actions.add_parser(
        "dechiffrer", parents=[communes], help="déchiffre avec une clé privée SSH"
    )
    for action, cle in ((chiffrer, "CLE_PUBLIQUE"), (dechiffrer, "CLE_PRIVEE")):
        action.add_argument("nom", metavar="NOM", help="variable à alimenter")
        action.add_argument("cle", metavar=cle, type=_fichier, help="chemin de la clé")
        action.add_argument(
            "texte", metavar="TEXTE", nargs="?", help="par défaut : entrée standard"
        )
    dechiffrer.add_argument(
        "--passphrase-fichier",
        type=Path,
        metavar="FICHIER",
        help="lit la passphrase dans un fichier au lieu du terminal",
    )
    return analyseur.parse_args()


def executer(args: argparse.Namespace, service: ServiceVariable) -> None:
    action = service.chiffrer if args.action == "chiffrer" else service.dechiffrer
    action(NomVariable(args.nom), _lire_texte(args.texte), args.cle)


def _fichier(valeur: str) -> Path:
    chemin = Path(valeur).expanduser()
    if not chemin.is_file():
        raise argparse.ArgumentTypeError(f"fichier introuvable : {valeur}")
    return chemin


def _lire_texte(argument: str | None) -> str:
    if argument is not None:
        return argument
    if sys.stdin.isatty():
        return getpass("Texte (saisie masquée) : ")
    try:
        texte = sys.stdin.buffer.read().decode()
    except UnicodeDecodeError:
        raise ErreurSecret("l'entrée standard n'est pas en UTF-8") from None
    # Retire le seul saut de ligne final ajouté par echo ou par un éditeur.
    return texte.removesuffix("\n").removesuffix("\r")
