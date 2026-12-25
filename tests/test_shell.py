"""De bout en bout : la variable est réellement alimentée dans le shell appelant."""

import os
import shutil
import subprocess
import sys

import pytest

PIEGES = 'l\'été à 5$ "ok" `id` $(id) \\ ’“”\n2e ligne'


def lancer(shell: str, script: str, **variables: object) -> subprocess.CompletedProcess:
    if not (executable := shutil.which(shell)):
        pytest.skip(f"{shell} absent")
    options = ["-NoProfile", "-Command"] if shell == "pwsh" else ["-c"]
    return subprocess.run(
        [executable, *options, script],
        env={**os.environ, "PY": sys.executable, **{n: str(v) for n, v in variables.items()}},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


@pytest.mark.skipif(os.name == "nt", reason="shell POSIX requis")
@pytest.mark.parametrize("shell", ["sh", "bash", "zsh"])
def test_posix(shell, moteur, cles, fichier_passphrase):
    resultat = lancer(
        shell,
        """
        eval "$("$PY" -m ssh_secret_env chiffrer --moteur $MOTEUR MDP "$PUB" "$TEXTE")" &&
        eval "$(printf '%s\\n' "$MDP" | "$PY" -m ssh_secret_env dechiffrer \
            --moteur $MOTEUR --passphrase-fichier "$PP" CLAIR "$PRIV")" &&
        printenv CLAIR
        """,
        MOTEUR=moteur,
        PUB=cles["ed25519"].publique,
        PRIV=cles["ed25519"].privee,
        PP=fichier_passphrase,
        TEXTE=PIEGES,
    )
    assert (resultat.returncode, resultat.stderr) == (0, "")
    assert resultat.stdout == PIEGES + "\n"


def test_powershell(moteur, cles, fichier_passphrase):
    resultat = lancer(
        "pwsh",
        """
        $o = '--shell', 'powershell', '--moteur', $env:MOTEUR
        $env:TEXTE | & $env:PY -m ssh_secret_env chiffrer @o MDP $env:PUB | Invoke-Expression
        & $env:PY -m ssh_secret_env dechiffrer @o --passphrase-fichier $env:PP `
            CLAIR $env:PRIV $env:MDP | Invoke-Expression
        if ($env:CLAIR -cne $env:TEXTE) { exit 1 }
        """,
        MOTEUR=moteur,
        PUB=cles["rsa"].publique,
        PRIV=cles["rsa"].privee,
        PP=fichier_passphrase,
        TEXTE=PIEGES,
    )
    assert (resultat.returncode, resultat.stderr) == (0, "")


@pytest.mark.skipif(os.name == "nt", reason="shell POSIX requis")
def test_echec_visible_et_variable_inchangee(cles):
    resultat = lancer(
        "bash",
        'CLAIR=avant; eval "$("$PY" -m ssh_secret_env dechiffrer CLAIR "$PRIV" zzz)"; '
        'echo "$? $CLAIR"',
        PRIV=cles["libre"].privee,
    )
    assert resultat.stdout == "1 avant\n"
