"""Where the passphrase comes from, including in a real terminal."""

import os
import select
import subprocess
import sys
import time

import pytest
from conftest import PASSPHRASE

from ssh_secret_env import encrypt
from ssh_secret_env.adapters.outbound.passphrase import FilePassphrase, SuppliedPassphrase

posix = pytest.mark.skipif(os.name == "nt", reason="POSIX terminal required")


@pytest.mark.parametrize("ending", ["", "\n", "\r\n"])
def test_file(tmp_path, ending):
    file = tmp_path / "pp"
    file.write_bytes(f" é {ending}".encode())
    assert FilePassphrase(file).get() == " é ".encode()


def test_passphrase_absent_from_repr():
    assert "confidential" not in repr(SuppliedPassphrase("confidential"))


@posix
def test_no_terminal(keys):
    """The passphrase is never read from standard input, where it could be echoed."""
    value = encrypt("secret", keys["ed25519"].public)
    result = subprocess.run(
        [sys.executable, "-m", "ssh_secret_env", "decrypt", "X", keys["ed25519"].private, value],
        input=PASSPHRASE + "\n",
        capture_output=True,
        start_new_session=True,
        encoding="utf-8",
        check=False,
    )
    assert (result.returncode, result.stdout) == (1, "false\n")
    assert "--passphrase-file" in result.stderr


@posix
def test_in_a_terminal(keys):
    """The ciphertext arrives through a pipe, the passphrase is read from the terminal, unechoed."""
    import pty

    value = encrypt("my secret", keys["ed25519"].public)
    command = (
        f"eval \"$(echo {value} | '{sys.executable}' -m ssh_secret_env decrypt PLAIN "
        f'\'{keys["ed25519"].private}\')"; echo "[$PLAIN]"'
    )
    pid, terminal = pty.fork()
    if pid == 0:
        os.execvp("sh", ["sh", "-c", command])

    screen, answered, deadline = b"", False, time.monotonic() + 30
    while time.monotonic() < deadline:
        if select.select([terminal], [], [], 0.2)[0]:
            try:
                screen += os.read(terminal, 4096)
            except OSError:  # process ended
                break
        if not answered and b"passphrase" in screen:
            os.write(terminal, PASSPHRASE.encode() + b"\n")
            answered = True
    os.close(terminal)
    os.waitpid(pid, 0)

    assert "[my secret]" in screen.decode()
    assert PASSPHRASE not in screen.decode()
