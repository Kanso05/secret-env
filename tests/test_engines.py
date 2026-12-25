"""The engines honour the same contract, with real keys."""

import sys
from types import ModuleType

import pytest
from conftest import PASSPHRASE

from ssh_secret_env.composition import create_engine
from ssh_secret_env.domain.model import PassphraseRequired, SecretError

PP = PASSPHRASE.encode()


@pytest.fixture
def e(engine):
    return create_engine(engine)


@pytest.mark.parametrize("key_type", ["ed25519", "rsa", "rsa_pem"])
def test_round_trip_with_passphrase(e, keys, key_type):
    cipher = e.encrypt(b"secret", keys[key_type].public)
    assert b"secret" not in cipher
    assert e.decrypt(cipher, keys[key_type].private, PP) == b"secret"


def test_key_without_passphrase(e, keys):
    cipher = e.encrypt(b"secret", keys["free"].public)
    assert e.decrypt(cipher, keys["free"].private, None) == b"secret"


def test_encryption_is_not_deterministic(e, keys):
    assert e.encrypt(b"x", keys["free"].public) != e.encrypt(b"x", keys["free"].public)


@pytest.mark.parametrize("key_type", ["ed25519", "rsa_pem"])
def test_passphrase_required_then_incorrect(e, keys, key_type):
    cipher = e.encrypt(b"secret", keys[key_type].public)
    with pytest.raises(PassphraseRequired):
        e.decrypt(cipher, keys[key_type].private, None)
    with pytest.raises(SecretError, match="incorrect passphrase"):
        e.decrypt(cipher, keys[key_type].private, b"no")


def test_wrong_key_or_altered_text(e, keys):
    cipher = e.encrypt(b"secret", keys["ed25519"].public)
    altered = cipher[:-1] + bytes([cipher[-1] ^ 1])
    for text, key, passphrase in (
        (cipher, "free", None),
        (altered, "ed25519", PP),
        (cipher[:50], "ed25519", PP),
        (b"something else", "ed25519", PP),
    ):
        with pytest.raises(SecretError, match="decryption failed"):
            e.decrypt(text, keys[key].private, passphrase)


def test_public_key_rejected(e, keys, tmp_path):
    empty = tmp_path / "empty.pub"
    empty.touch()
    truncated = tmp_path / "truncated.pub"
    truncated.write_bytes(keys["ed25519"].public.read_bytes()[:40])
    for path in (keys["ecdsa"].public, keys["ed25519"].private, empty, truncated):
        with pytest.raises(SecretError, match="public key"):
            e.encrypt(b"secret", path)


def test_private_key_rejected(e, keys):
    cipher = e.encrypt(b"secret", keys["free"].public)
    for path, passphrase in ((keys["ecdsa"].private, PP), (keys["free"].public, None)):
        with pytest.raises(SecretError):
            e.decrypt(cipher, path, passphrase)


def test_missing_key(e, keys, tmp_path):
    with pytest.raises(FileNotFoundError):
        e.encrypt(b"secret", tmp_path / "missing.pub")
    with pytest.raises(FileNotFoundError):
        e.decrypt(e.encrypt(b"s", keys["free"].public), tmp_path / "missing", None)


def test_unknown_engine():
    with pytest.raises(ValueError, match="unknown engine"):
        create_engine("other")


@pytest.mark.parametrize(
    ("module", "message"),
    [
        (None, r"pip install 'ssh-secret-env\[pyage\]'"),  # pyage is not installed
        (ModuleType("age.file"), "unusable"),  # pyage is installed, but its import fails
    ],
)
def test_pyage_unavailable(monkeypatch, module, message):
    monkeypatch.delitem(sys.modules, "ssh_secret_env.adapters.outbound.engine_pyage", raising=False)
    monkeypatch.setitem(sys.modules, "age.file", module)
    with pytest.raises(SecretError, match=message):
        create_engine("pyage")
