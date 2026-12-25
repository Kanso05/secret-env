"""Commande secret-env : compose le cœur pour un usage en ligne de commande."""

import argparse
import sys
import traceback

from .adaptateurs.entrants import cli
from .adaptateurs.sortants.export_shell import EXPORTS, SHELL_PAR_DEFAUT
from .adaptateurs.sortants.passphrase import PassphraseFichier, PassphraseTerminal
from .application.ports import SourcePassphrase
from .application.services import ServiceSecret, ServiceVariable
from .composition import MOTEUR_PAR_DEFAUT, MOTEURS, creer_moteur
from .domaine.modele import ErreurSecret


def main() -> int:
    # Un « \r » final (Windows) serait pris dans la valeur par Git Bash.
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")  # type: ignore[union-attr]
    export = None
    try:
        args = cli.analyser(MOTEURS, MOTEUR_PAR_DEFAUT, tuple(EXPORTS), SHELL_PAR_DEFAUT)
        export = EXPORTS[args.shell]()
        export.verifier_sortie()
        secrets = ServiceSecret(creer_moteur(args.moteur), _passphrase(args))
        cli.executer(args, ServiceVariable(secrets, export))
        return 0
    except (ErreurSecret, OSError) as erreur:
        print(f"secret-env : {erreur}", file=sys.stderr)
    except KeyboardInterrupt:
        print("\nsecret-env : interrompu", file=sys.stderr)
    except Exception:  # noqa: BLE001 - imprévu : trace complète, puis échec signalé au shell
        traceback.print_exc()
    (export or EXPORTS[SHELL_PAR_DEFAUT]()).signaler_echec()
    return 1


def _passphrase(args: argparse.Namespace) -> SourcePassphrase:
    fichier = getattr(args, "passphrase_fichier", None)
    return PassphraseFichier(fichier) if fichier else PassphraseTerminal()


if __name__ == "__main__":
    sys.exit(main())
