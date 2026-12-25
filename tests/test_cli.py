"""Ligne de commande, exécutée dans le processus de test."""

import base64
import io
import re
import shlex
import sys

import pytest

from ssh_secret_env import __main__, chiffrer, dechiffrer
from ssh_secret_env.adaptateurs.entrants import cli

ECHEC = {"posix": "false\n", "powershell": "throw 'secret-env : echec'\n"}


@pytest.fixture
def lancer(monkeypatch, capsys):
    def _lancer(*arguments, entree: bytes | None = b"") -> tuple[int, str, str]:
        """entree=None simule un clavier."""
        monkeypatch.setattr(sys, "argv", ["secret-env", *map(str, arguments)])
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(entree or b"")))
        monkeypatch.setattr(sys.stdin, "isatty", lambda: entree is None)
        code = __main__.main()
        return code, *capsys.readouterr()

    return _lancer


def valeur_exportee(sortie: str, shell: str, nom: str) -> str:
    if shell == "posix":
        mot_cle, affectation = shlex.split(sortie)
        assert mot_cle == "export"
        cle, _, valeur = affectation.partition("=")
        assert cle == nom
        return valeur
    assert sortie.isascii()
    assert sortie.count("\n") == 1
    trouve = re.fullmatch(rf"\$env:{nom} = .*FromBase64String\('(.*)'\)\)\n", sortie)
    return base64.b64decode(trouve[1]).decode()


@pytest.mark.parametrize("shell", ["posix", "powershell"])
def test_aller_retour(lancer, cles, fichier_passphrase, moteur, shell):
    options = ("--shell", shell, "--moteur", moteur)
    texte = "l'été ’“”\n2e ligne"

    code, sortie, _ = lancer("chiffrer", *options, "MDP", cles["ed25519"].publique, texte)
    assert code == 0
    valeur = valeur_exportee(sortie, shell, "MDP")

    code, sortie, _ = lancer(
        "dechiffrer",
        *options,
        "--passphrase-fichier",
        fichier_passphrase,
        "CLAIR",
        cles["ed25519"].privee,
        valeur,
    )
    assert code == 0
    assert valeur_exportee(sortie, shell, "CLAIR") == texte


@pytest.mark.parametrize(
    ("entree", "attendu"),
    [(b"abc", "abc"), (b"abc\n", "abc"), (b"abc\r\n", "abc"), (b"abc\n\n", "abc\n")],
)
def test_entree_standard(lancer, cles, monkeypatch, entree, attendu):
    recus = []
    monkeypatch.setattr(cli.ServiceVariable, "chiffrer", lambda _, *recu: recus.append(recu[1]))
    assert lancer("chiffrer", "MDP", cles["libre"].publique, entree=entree)[0] == 0
    assert recus == [attendu]


def test_saisie_masquee_si_aucun_texte(lancer, cles, monkeypatch):
    monkeypatch.setattr(cli, "getpass", lambda invite: "saisi")
    code, sortie, _ = lancer("chiffrer", "MDP", cles["libre"].publique, entree=None)
    assert code == 0
    assert dechiffrer(valeur_exportee(sortie, "posix", "MDP"), cles["libre"].privee) == "saisi"


@pytest.mark.parametrize("shell", ["posix", "powershell"])
@pytest.mark.parametrize(
    ("arguments", "entree", "message"),
    [
        (("dechiffrer", "CLAIR", "libre", "zzz"), b"", "base64"),
        (("dechiffrer", "CLAIR", "libre"), b"", "texte vide"),
        (("chiffrer", "CLAIR", "libre.pub"), b"\xff", "UTF-8"),
        (("chiffrer", "X;id", "libre.pub", "abc"), b"", "nom de variable invalide"),
        (("chiffrer", "X", "absente.pub", "abc"), b"", "fichier introuvable"),
        (("chiffrer", "X"), b"", "CLE_PUBLIQUE"),
    ],
)
def test_echec_transmis_au_shell(lancer, cles, monkeypatch, shell, arguments, entree, message):
    monkeypatch.setattr(__main__, "SHELL_PAR_DEFAUT", shell)
    monkeypatch.chdir(cles["libre"].privee.parent)
    code, sortie, erreur = lancer(*arguments, entree=entree)
    assert (code, sortie) == (1, ECHEC[shell])
    assert erreur.startswith("secret-env : ")
    assert message in erreur


@pytest.mark.parametrize(
    ("exception", "message"),
    [(KeyboardInterrupt, "interrompu"), (RuntimeError, "Traceback")],
)
def test_interruption_et_imprevu(lancer, cles, monkeypatch, exception, message):
    def echouer(_):
        raise exception

    monkeypatch.setattr(__main__, "creer_moteur", echouer)
    code, sortie, erreur = lancer("chiffrer", "X", cles["libre"].publique, "abc")
    assert (code, sortie) == (1, "false\n")
    assert message in erreur


def test_refus_sans_eval(lancer, cles, monkeypatch):
    """Lancée directement dans un terminal, la commande n'affiche jamais le secret."""
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    valeur = chiffrer("secret", cles["libre"].publique)
    code, sortie, erreur = lancer("dechiffrer", "X", cles["libre"].privee, valeur)
    assert (code, sortie) == (1, "")
    assert "eval" in erreur


def test_aide(lancer):
    with pytest.raises(SystemExit) as fin:
        lancer("--help")
    assert fin.value.code == 0
