"""A variable can hold one encrypted value per key: ID:VALUE,ID:VALUE."""

import base64
import shutil
import struct
import subprocess

import pytest

from ssh_secret_env.adapters.outbound.key_directory import KeyDirectory
from ssh_secret_env.domain.keys import parse_public_key, private_key_id
from ssh_secret_env.domain.model import SecretError
from ssh_secret_env.domain.table import format_table, parse_table

A = "A" * 27
B = "B" * 26 + "+"
VALUE = "YWdlLWVuY3J5cHRpb24ub3JnL3Yx/+=="


def test_round_trip():
    entries = {A: "QUJD", B: VALUE}
    text = format_table(entries)
    assert text == f"{A}:QUJD,{B}:{VALUE}"
    assert parse_table(text) == entries
    assert list(parse_table(text)) == [A, B]  # the order is kept


def test_plain_value_is_not_a_table():
    assert parse_table("QUJDREVGRw==") is None
    assert parse_table("  QUJD\n") is None


def test_whitespace_around_a_table_is_ignored():
    assert parse_table(f"\n {A}:QUJD \n") == {A: "QUJD"}


@pytest.mark.parametrize(
    "text",
    [
        f"{A}:",  # no value
        ":QUJD",  # no id
        f"{A[:-1]}:QUJD",  # id too short
        f"{A}x:QUJD",  # id too long
        f"{A}:QU JD",  # space in the value
        f"{A}:QUJD=x",  # padding in the middle
        f"{A}:QUJD,",  # trailing comma
        f"{A}:QUJD,{A}:REVG",  # duplicated id
        f"{A}:QUJD:REVG",  # a second colon
        "not a table: at all",
    ],
)
def test_malformed_tables_are_rejected(text):
    with pytest.raises(SecretError):
        parse_table(text)


def test_key_id_is_the_sha1_of_the_public_blob(keys):
    text = keys["ed25519"].public.read_text()
    key = parse_public_key(keys["ed25519"].public, text)
    assert len(key.key_id) == 27
    assert "=" not in key.key_id
    assert key.key_id != key.fingerprint  # not the SHA-256 one
    assert parse_public_key(keys["rsa"].public, keys["rsa"].public.read_text()).key_id != key.key_id


@pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="ssh-keygen not found")
@pytest.mark.parametrize("name", ["ed25519", "rsa"])
def test_key_id_matches_ssh_keygen(keys, name):
    """The same identifier as `ssh-keygen -E sha1 -lf KEY.pub`, after "SHA1:"."""
    shown = subprocess.run(
        ["ssh-keygen", "-E", "sha1", "-lf", str(keys[name].public)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    expected = shown.split()[1].removeprefix("SHA1:")
    key = parse_public_key(keys[name].public, keys[name].public.read_text())
    assert key.key_id == expected
    assert base64.b64decode(key.key_id + "=")  # a valid unpadded base64


@pytest.mark.parametrize("name", ["ed25519", "rsa", "free"])
def test_private_key_id_is_found_without_the_passphrase(keys, name):
    """Every key but "free" is protected: the public part is still readable."""
    public = parse_public_key(keys[name].public, keys[name].public.read_text())
    assert private_key_id(keys[name].private.read_text()) == public.key_id


@pytest.mark.parametrize(
    "body",
    ["!!!", "QUJD", "b3BlbnNzaC1rZXktdjEA"],  # not base64, wrong magic, magic then nothing
)
def test_private_key_id_of_unreadable_text(body):
    text = f"-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----"
    assert private_key_id(text) is None
    assert private_key_id("") is None
    assert private_key_id("not a key") is None


def test_private_key_id_of_a_pem_key_is_unknown(keys):
    """A traditional PEM RSA key has no readable public part."""
    assert private_key_id(keys["rsa_pem"].private.read_text()) is None


def armored(raw: bytes) -> str:
    body = base64.b64encode(raw).decode()
    return f"-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----"


def test_private_key_id_of_a_truncated_or_empty_key_list():
    magic = b"openssh-key-v1\0"
    empty = struct.pack(">I", 0)
    assert private_key_id(armored(magic + struct.pack(">I", 99) + b"abc")) is None  # cut short
    assert private_key_id(armored(magic + empty * 3 + struct.pack(">I", 0))) is None  # no key


def test_private_key_id_through_the_catalog(tmp_path, keys):
    catalog = KeyDirectory()
    assert catalog.private_key_id(keys["free"].private) is not None
    binary = tmp_path / "binary"
    binary.write_bytes(b"\xff\xfe")
    assert catalog.private_key_id(binary) is None
    with pytest.raises(FileNotFoundError):
        catalog.private_key_id(tmp_path / "missing")
