"""Where the passphrase comes from, including in a real terminal."""

import io
import os
import select
import subprocess
import sys
import time

import pytest
from conftest import PASSPHRASE

from ssh_secret_env import __main__, encrypt
from ssh_secret_env.adapters.outbound.passphrase import (
    FilePassphrase,
    KeyringPassphrase,
    SuppliedPassphrase,
)
from ssh_secret_env.domain.model import SecretError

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


# ---- system keystore -----------------------------------------------------------------


@pytest.fixture
def keystore():
    """An in-memory keystore standing in for the system one."""
    keyring = pytest.importorskip("keyring")
    from keyring.backend import KeyringBackend

    class Memory(KeyringBackend):
        priority = 1

        def __init__(self):
            super().__init__()
            self.data = {}

        def get_password(self, service, username):
            return self.data.get((service, username))

        def set_password(self, service, username, password):
            self.data[service, username] = password

        def delete_password(self, service, username):
            del self.data[service, username]

    backend = Memory()
    previous = keyring.get_keyring()
    keyring.set_keyring(backend)
    yield backend
    keyring.set_keyring(previous)


@pytest.fixture
def launch_decrypt(monkeypatch, capsys):
    def _launch(*arguments):
        monkeypatch.setattr(sys, "argv", ["secret-env", "decrypt", "X", *map(str, arguments)])
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"")))
        code = __main__.main()
        return code, *capsys.readouterr()

    return _launch


def test_keyring_returns_the_stored_passphrase(keystore):
    keystore.set_password("secret-env", "id", " é pass ")
    assert KeyringPassphrase("id").get() == " é pass ".encode()


def test_keyring_missing_entry_explains_how_to_store_it(keystore):
    with pytest.raises(SecretError, match="keyring set secret-env id"):
        KeyringPassphrase("id").get()


def test_keyring_package_missing(monkeypatch):
    monkeypatch.setitem(sys.modules, "keyring", None)
    with pytest.raises(SecretError, match=r"ssh-secret-env\[keyring\]"):
        KeyringPassphrase("id").get()


def test_decrypt_with_the_keystore(keystore, keys, launch_decrypt):
    keystore.set_password("secret-env", keys["ed25519"].private.name, PASSPHRASE)
    value = encrypt("from the keystore", keys["ed25519"].public)
    code, out, err = launch_decrypt("--keyring", keys["ed25519"].private, value)
    assert (code, err) == (0, "")
    assert "from the keystore" in out


def test_decrypt_with_a_named_entry(keystore, keys, launch_decrypt):
    keystore.set_password("secret-env", "prod", PASSPHRASE)
    value = encrypt("named", keys["ed25519"].public)
    code, out, _ = launch_decrypt(
        "--keyring", "--keyring-entry", "prod", keys["ed25519"].private, value
    )
    assert code == 0
    assert "named" in out


def test_keyring_and_passphrase_file_are_exclusive(keys, tmp_path, launch_decrypt):
    code, _, err = launch_decrypt(
        "--keyring", "--passphrase-file", tmp_path / "pp", keys["ed25519"].private, "zzz"
    )
    assert code == 1
    assert "not allowed with" in err


def test_keyring_entry_requires_keyring(keys, launch_decrypt):
    code, out, err = launch_decrypt("--keyring-entry", "prod", keys["ed25519"].private, "zzz")
    assert (code, out) == (1, "false\n")
    assert "--keyring-entry requires --keyring" in err
