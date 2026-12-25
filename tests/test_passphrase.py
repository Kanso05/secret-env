"""Provenance de la passphrase, y compris dans un vrai terminal."""

import os
import select
import subprocess
import sys
import time

import pytest
from conftest import PASSPHRASE

from ssh_secret_env import chiffrer
from ssh_secret_env.adaptateurs.sortants.passphrase import PassphraseFichier, PassphraseFournie

posix = pytest.mark.skipif(os.name == "nt", reason="terminal POSIX requis")


@pytest.mark.parametrize("fin", ["", "\n", "\r\n"])
def test_fichier(tmp_path, fin):
    fichier = tmp_path / "pp"
    fichier.write_bytes(f" é {fin}".encode())
    assert PassphraseFichier(fichier).obtenir() == " é ".encode()


def test_passphrase_absente_des_traces():
    assert "confidentiel" not in repr(PassphraseFournie("confidentiel"))


@posix
def test_sans_terminal(cles):
    """La passphrase n'est jamais lue sur l'entrée standard, où elle pourrait s'afficher."""
    valeur = chiffrer("secret", cles["ed25519"].publique)
    resultat = subprocess.run(
        [sys.executable, "-m", "ssh_secret_env", "dechiffrer", "X", cles["ed25519"].privee, valeur],
        input=PASSPHRASE + "\n",
        capture_output=True,
        start_new_session=True,
        encoding="utf-8",
        check=False,
    )
    assert (resultat.returncode, resultat.stdout) == (1, "false\n")
    assert "--passphrase-fichier" in resultat.stderr


@posix
def test_dans_un_terminal(cles):
    """Le chiffré arrive par un tube, la passphrase est lue sur le terminal, sans écho."""
    import pty

    valeur = chiffrer("mon secret", cles["ed25519"].publique)
    commande = (
        f"eval \"$(echo {valeur} | '{sys.executable}' -m ssh_secret_env dechiffrer CLAIR "
        f'\'{cles["ed25519"].privee}\')"; echo "[$CLAIR]"'
    )
    pid, terminal = pty.fork()
    if pid == 0:
        os.execvp("sh", ["sh", "-c", commande])

    ecran, repondu, limite = b"", False, time.monotonic() + 30
    while time.monotonic() < limite:
        if select.select([terminal], [], [], 0.2)[0]:
            try:
                ecran += os.read(terminal, 4096)
            except OSError:  # fin du processus
                break
        if not repondu and b"Passphrase" in ecran:
            os.write(terminal, PASSPHRASE.encode() + b"\n")
            repondu = True
    os.close(terminal)
    os.waitpid(pid, 0)

    assert "[mon secret]" in ecran.decode()
    assert PASSPHRASE not in ecran.decode()
