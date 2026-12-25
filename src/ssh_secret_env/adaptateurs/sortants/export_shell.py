"""Adaptateurs de sortie : alimentent la variable dans le shell appelant.

Un processus ne peut pas modifier l'environnement de son parent. On écrit donc
sur la sortie standard l'instruction que le shell appelant doit évaluer.
"""

import base64
import os
import shlex
import sys
from abc import ABC, abstractmethod

from ...domaine.modele import ErreurSecret, NomVariable


class ExportShell(ABC):
    usage: str
    # Évaluer une sortie vide réussit : sans instruction d'échec, l'erreur passerait inaperçue.
    echec: str

    def verifier_sortie(self) -> None:
        if sys.stdout.isatty():
            raise ErreurSecret(f"la variable doit être définie par le shell : {self.usage}")

    def signaler_echec(self) -> None:
        if not sys.stdout.isatty():
            print(self.echec)

    @abstractmethod
    def definir(self, nom: NomVariable, valeur: str) -> None: ...


class ExportPosix(ExportShell):
    usage = 'eval "$(secret-env …)"'
    echec = "false"

    def definir(self, nom: NomVariable, valeur: str) -> None:
        print(f"export {nom.valeur}={shlex.quote(valeur)}")


class ExportPowerShell(ExportShell):
    usage = "secret-env … | Invoke-Expression"
    echec = "throw 'secret-env : echec'"

    def definir(self, nom: NomVariable, valeur: str) -> None:
        # Instruction en ASCII pur sur une ligne : insensible aux guillemets
        # typographiques, aux sauts de ligne et à la page de code de la console.
        encodee = base64.b64encode(valeur.encode()).decode()
        print(
            f"$env:{nom.valeur} = [Text.Encoding]::UTF8.GetString("
            f"[Convert]::FromBase64String('{encodee}'))"
        )


EXPORTS: dict[str, type[ExportShell]] = {"posix": ExportPosix, "powershell": ExportPowerShell}
SHELL_PAR_DEFAUT = "powershell" if os.name == "nt" else "posix"
