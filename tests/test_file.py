"""The encrypt-file command: a file in, a base64 .b64 file out."""

import base64
import shutil
import subprocess
import sys

import pytest
from conftest import PASSPHRASE

from ssh_secret_env import __main__
from ssh_secret_env.composition import create_engine


@pytest.fixture
def run(monkeypatch, capsys, tmp_path):
    monkeypatch.chdir(tmp_path)

    def _run(*arguments):
        monkeypatch.setattr(sys, "argv", ["secret-env", "encrypt-file", *map(str, arguments)])
        code = __main__.main()
        return code, *capsys.readouterr()

    return _run


def decrypted(output, keys, engine, key_type="ed25519") -> bytes:
    text = output.read_text(encoding="ascii")
    assert text.endswith("\n") and text.count("\n") == 1  # a single line
    return create_engine(engine).decrypt(
        base64.b64decode(text.strip(), validate=True), keys[key_type].private, PASSPHRASE.encode()
    )


@pytest.mark.parametrize("key_type", ["ed25519", "rsa"])
@pytest.mark.parametrize(
    "content",
    [b"plain text\n", bytes(range(256)) * 40, b"", "été 🔑".encode()],
    ids=["text", "binary", "empty", "utf8"],
)
def test_round_trip(run, tmp_path, keys, engine, key_type, content):
    source = tmp_path / "data.bin"
    source.write_bytes(content)

    code, out, err = run(source, keys[key_type].public, "--engine", engine)

    assert (code, out) == (0, "")
    assert "data.bin.b64" in err
    assert decrypted(tmp_path / "data.bin.b64", keys, engine, key_type) == content
    assert source.read_bytes() == content  # the original is untouched


def test_explicit_output_and_tilde(run, tmp_path, keys, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    (tmp_path / "in.txt").write_text("secret")
    code, _, _ = run(tmp_path / "in.txt", keys["free"].public, "-o", "~/out.b64")
    assert code == 0
    assert (tmp_path / "out.b64").exists()
    assert not (tmp_path / "in.txt.b64").exists()


def test_output_is_standard_base64_of_age_format(run, tmp_path, keys):
    (tmp_path / "in.txt").write_text("secret")
    assert run(tmp_path / "in.txt", keys["free"].public)[0] == 0
    raw = base64.b64decode((tmp_path / "in.txt.b64").read_text())
    assert raw.startswith(b"age-encryption.org/v1")
    assert b"secret" not in raw


@pytest.mark.skipif(shutil.which("base64") is None, reason="base64 command not found")
def test_decodable_with_the_base64_command(run, tmp_path, keys):
    (tmp_path / "in.txt").write_text("secret")
    run(tmp_path / "in.txt", keys["free"].public)
    decoded = subprocess.run(
        ["base64", "-d", str(tmp_path / "in.txt.b64")], capture_output=True, check=True
    ).stdout
    assert decoded.startswith(b"age-encryption.org/v1")


def test_existing_output_is_not_overwritten_without_force(run, tmp_path, keys):
    source = tmp_path / "in.txt"
    source.write_text("secret")
    target = tmp_path / "in.txt.b64"
    target.write_text("precious")

    code, out, err = run(source, keys["free"].public)
    assert (code, out, target.read_text()) == (1, "", "precious")
    assert "already exists" in err

    assert run(source, keys["free"].public, "--force")[0] == 0
    assert target.read_text() != "precious"


def test_never_overwrites_the_source(run, tmp_path, keys):
    source = tmp_path / "in.txt"
    source.write_text("secret")
    code, out, err = run(source, keys["free"].public, "-o", source, "--force")
    assert (code, out, source.read_text()) == (1, "", "secret")
    assert "overwrite the file to encrypt" in err


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (("missing.txt", "{key}"), "file not found"),
        (("{src}", "missing.pub"), "file not found"),
        (("{src}", "{private}"), "public key"),
        (("{src}", "{key}", "-o", "no/such/dir/out.b64"), "No such file"),
        (("{src}",), "PUBLIC_KEY"),
    ],
)
def test_failures_keep_standard_output_clean(run, tmp_path, keys, args, message):
    (tmp_path / "in.txt").write_text("secret")
    fill = {
        "{src}": tmp_path / "in.txt",
        "{key}": keys["free"].public,
        "{private}": keys["free"].private,
    }
    code, out, err = run(*(fill.get(a, a) for a in args))
    assert (code, out) == (1, "")  # never "false": this command is not evaluated by a shell
    assert err.count("secret-env: ") == 1
    assert message in err
    assert not list(tmp_path.glob("*.b64"))
