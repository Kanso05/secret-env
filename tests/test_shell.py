"""End to end: the variable is really set in the calling shell."""

import os
import shutil
import subprocess
import sys

import pytest

TRAPS = 'l\'été à 5$ "ok" `id` $(id) \\ ’“”\n2nd line'


def launch(shell: str, script: str, **variables: object) -> subprocess.CompletedProcess:
    if not (executable := shutil.which(shell)):
        pytest.skip(f"{shell} not found")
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


@pytest.mark.skipif(os.name == "nt", reason="POSIX shell required")
@pytest.mark.parametrize("shell", ["sh", "bash", "zsh", "ksh"])
def test_posix(shell, engine, keys, passphrase_file):
    result = launch(
        shell,
        """
        eval "$("$PY" -m ssh_secret_env encrypt --engine $ENGINE MDP "$PUB" "$TEXTE")" &&
        eval "$(printf '%s\\n' "$MDP" | "$PY" -m ssh_secret_env decrypt \
            --engine $ENGINE --passphrase-file "$PP" PLAIN "$PRIV")" &&
        printenv PLAIN
        """,
        ENGINE=engine,
        PUB=keys["ed25519"].public,
        PRIV=keys["ed25519"].private,
        PP=passphrase_file,
        TEXTE=TRAPS,
    )
    assert (result.returncode, result.stderr) == (0, "")
    assert result.stdout == TRAPS + "\n"


def test_powershell(engine, keys, passphrase_file):
    result = launch(
        "pwsh",
        """
        $o = '--shell', 'powershell', '--engine', $env:ENGINE
        $env:TEXTE | & $env:PY -m ssh_secret_env encrypt @o MDP $env:PUB | Invoke-Expression
        & $env:PY -m ssh_secret_env decrypt @o --passphrase-file $env:PP `
            PLAIN $env:PRIV $env:MDP | Invoke-Expression
        if ($env:PLAIN -cne $env:TEXTE) { exit 1 }
        """,
        ENGINE=engine,
        PUB=keys["rsa"].public,
        PRIV=keys["rsa"].private,
        PP=passphrase_file,
        TEXTE=TRAPS,
    )
    assert (result.returncode, result.stderr) == (0, "")


@pytest.mark.skipif(os.name == "nt", reason="POSIX shell required")
def test_visible_failure_and_variable_unchanged(keys):
    result = launch(
        "bash",
        'PLAIN=before; eval "$("$PY" -m ssh_secret_env decrypt PLAIN "$PRIV" zzz)"; '
        'echo "$? $PLAIN"',
        PRIV=keys["free"].private,
    )
    assert result.stdout == "1 before\n"
