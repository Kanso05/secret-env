"""Public API of the library."""

import base64

import pyrage
import pytest
from conftest import PASSPHRASE

import ssh_secret_env
from ssh_secret_env import PassphraseRequired, SecretError, decrypt, encrypt
from ssh_secret_env.composition import create_engine


def test_exported_names():
    assert set(ssh_secret_env.__all__) == {
        "PassphraseRequired",
        "SecretError",
        "decrypt",
        "encrypt",
    }


def test_default_engine(keys):
    """Public contract: changing it would make already encrypted values unreadable."""
    value = encrypt("secret", keys["free"].public)
    assert decrypt(value, keys["free"].private, engine="pyrage") == "secret"
    with pytest.raises(SecretError, match="another engine"):
        decrypt(value, keys["free"].private, engine="pyage")


@pytest.mark.parametrize("key_type", ["ed25519", "rsa"])
def test_round_trip(keys, engine, key_type):
    value = encrypt("été 🔑\n2nd line", keys[key_type].public, engine=engine)
    assert value.isascii()
    assert "\n" not in value
    plain = decrypt(value, keys[key_type].private, passphrase=PASSPHRASE, engine=engine)
    assert plain == "été 🔑\n2nd line"


def test_missing_or_incorrect_passphrase(keys, engine):
    value = encrypt("secret", keys["ed25519"].public, engine=engine)
    with pytest.raises(PassphraseRequired):
        decrypt(value, keys["ed25519"].private, engine=engine)
    with pytest.raises(SecretError, match="incorrect passphrase"):
        decrypt(value, keys["ed25519"].private, passphrase="no", engine=engine)


def test_text_path_with_tilde(keys, engine, monkeypatch):
    for variable in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(variable, str(keys["free"].private.parent))
    value = encrypt("secret", "~/free.pub", engine=engine)
    assert decrypt(value, "~/free", engine=engine) == "secret"


def test_binary_content_rejected(keys, engine):
    binary = create_engine(engine).encrypt(b"\xff\xfe", keys["free"].public)
    with pytest.raises(SecretError, match="UTF-8"):
        decrypt(base64.b64encode(binary).decode(), keys["free"].private, engine=engine)


def test_armored_format_accepted(keys):
    recipient = pyrage.ssh.Recipient.from_str(keys["free"].public.read_text())
    armored = pyrage.encrypt(b"secret", [recipient], armored=True).decode()
    assert armored.startswith("-----BEGIN AGE ENCRYPTED FILE-----")
    assert decrypt(armored, keys["free"].private) == "secret"
