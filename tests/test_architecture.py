"""Règle de dépendance : le cœur ignore les adaptateurs et les paquets tiers."""

import ast
import sys
from pathlib import Path

import pytest

import ssh_secret_env

RACINE = Path(ssh_secret_env.__file__).parent
COUCHES_AUTORISEES = {"domaine": {"domaine"}, "application": {"domaine", "application"}}


@pytest.mark.parametrize("couche", COUCHES_AUTORISEES)
def test_le_coeur_ne_depend_que_de_lui_meme(couche):
    fautifs = []
    for fichier in (RACINE / couche).glob("*.py"):
        for noeud in ast.walk(ast.parse(fichier.read_text(encoding="utf-8"))):
            if isinstance(noeud, ast.Import):
                imports = [(0, alias.name) for alias in noeud.names]
            elif isinstance(noeud, ast.ImportFrom):
                imports = [(noeud.level, noeud.module or "")]
            else:
                continue
            for niveau, module in imports:
                tete = module.partition(".")[0]
                permis = {
                    0: tete in sys.stdlib_module_names,
                    1: True,
                    2: tete in COUCHES_AUTORISEES[couche],
                }
                if not permis.get(niveau, False):
                    fautifs.append(f"{fichier.name}:{noeud.lineno} importe {module}")
    assert not fautifs
