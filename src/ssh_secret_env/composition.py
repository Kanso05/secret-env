"""Choix du moteur, commun à l'API Python et à la ligne de commande."""

from .application.ports import Moteur
from .domaine.modele import ErreurSecret

MOTEURS = ("pyrage", "pyage")
# Contrat public : en changer rendrait illisibles les valeurs déjà chiffrées.
MOTEUR_PAR_DEFAUT = "pyrage"


def creer_moteur(nom: str) -> Moteur:
    if nom == "pyrage":
        from .adaptateurs.sortants.moteur_pyrage import MoteurPyrage

        return MoteurPyrage()
    if nom == "pyage":
        try:
            from .adaptateurs.sortants.moteur_pyage import MoteurPyage
        except ModuleNotFoundError as erreur:
            raise ErreurSecret(
                "moteur pyage absent : pip install 'ssh-secret-env[pyage]'"
            ) from erreur
        except ImportError as erreur:
            # pyage importe des types que cryptography a dépréciés et pourra retirer.
            raise ErreurSecret(
                f"moteur pyage inutilisable avec les versions installées : {erreur}"
            ) from erreur
        return MoteurPyage()
    raise ValueError(f"moteur inconnu : {nom!r} ; choix possibles : {', '.join(MOTEURS)}")
