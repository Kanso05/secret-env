"""Public API of the library."""

import base64

import pyrage
import pytest
from conftest import PASSPHRASE

import ssh_secret_env
from ssh_secret_env import PassphraseRequired, SecretError, decrypt, encrypt
from ssh_secret_env.composition import create_engine
from ssh_secret_env.domain.keys import parse_public_key
from ssh_secret_env.domain.table import format_table, parse_table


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


# ---- one value per key ----------------------------------------------------------------


def table_of(keys, engine, secrets: dict[str, str]) -> str:
    """A table with one value per key, built the way dotenv --update builds it."""
    entries = {}
    for name, secret in secrets.items():
        key = parse_public_key(keys[name].public, keys[name].public.read_text())
        entries[key.key_id] = encrypt(secret, keys[name].public, engine=engine)
    return format_table(entries)


def test_table_gives_each_key_its_own_value(keys, engine):
    table = table_of(keys, engine, {"ed25519": "for ed25519", "rsa": "for rsa", "free": "free"})
    protected = {"passphrase": PASSPHRASE}
    assert decrypt(table, keys["ed25519"].private, engine=engine, **protected) == "for ed25519"
    assert decrypt(table, keys["rsa"].private, engine=engine, **protected) == "for rsa"
    assert decrypt(table, keys["free"].private, engine=engine) == "free"


def test_table_without_a_value_for_the_key(keys, engine):
    table = table_of(keys, engine, {"ed25519": "x", "rsa": "y"})
    with pytest.raises(SecretError, match="no value for this key") as refusal:
        decrypt(table, keys["free"].private, engine=engine)
    # the message names the key and what the table holds, to find the missing server
    wanted = parse_public_key(keys["free"].public, keys["free"].public.read_text()).key_id
    assert wanted in str(refusal.value)
    assert all(entry_id in str(refusal.value) for entry_id in parse_table(table))


def test_table_with_a_pem_key_tries_every_value(keys):
    """A traditional PEM key shows no id: its value is found by trying them all."""
    ed = table_of(keys, "pyrage", {"ed25519": "other"})
    pem = encrypt("for pem", keys["rsa_pem"].public)
    table = format_table({**parse_table(ed), "P" * 27: pem})
    assert decrypt(table, keys["rsa_pem"].private, passphrase=PASSPHRASE) == "for pem"


def test_table_with_a_pem_key_and_no_matching_value(keys):
    table = table_of(keys, "pyrage", {"ed25519": "x", "free": "y"})
    with pytest.raises(SecretError, match="decryption failed"):
        decrypt(table, keys["rsa_pem"].private, passphrase=PASSPHRASE)


def test_table_decrypted_with_the_wrong_passphrase(keys):
    table = table_of(keys, "pyrage", {"ed25519": "x"})
    with pytest.raises(SecretError, match="incorrect passphrase"):
        decrypt(table, keys["ed25519"].private, passphrase="no")
    with pytest.raises(PassphraseRequired):
        decrypt(table, keys["ed25519"].private)


def test_malformed_table(keys):
    with pytest.raises(SecretError, match="malformed table entry"):
        decrypt("A:B", keys["free"].private)
