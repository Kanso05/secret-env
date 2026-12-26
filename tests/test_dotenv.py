"""The dotenv command: pick a public key, type a secret, get the .env line."""

import io
import sys
from pathlib import Path

import pytest

from ssh_secret_env import __main__, decrypt
from ssh_secret_env.adapters.inbound import cli
from ssh_secret_env.adapters.outbound.key_directory import KeyDirectory
from ssh_secret_env.domain.keys import parse_public_key


def test_parse_public_key(keys):
    key = parse_public_key(keys["ed25519"].public, keys["ed25519"].public.read_text())
    assert (key.type, key.comment) == ("ssh-ed25519", "test")
    assert key.fingerprint.startswith("SHA256:")
    assert "=" not in key.fingerprint


@pytest.mark.parametrize(
    "text",
    [
        "",
        "ssh-ed25519",
        "ssh-dss AAAA x",
        "ssh-ed25519 not~base64 x",
        "ssh-ed25519 AAAA a\nssh-rsa AAAA b",
    ],
)
def test_parse_public_key_rejected(text):
    assert parse_public_key(Path("k.pub"), text) is None


def test_directory_lists_supported_public_keys_only(keys):
    found = KeyDirectory().find(keys["free"].public.parent)
    # ecdsa.pub is not supported; private keys have no .pub extension
    assert [key.path.name for key in found] == ["ed25519.pub", "free.pub", "rsa.pub", "rsa_pem.pub"]


def test_single_file_location(keys):
    assert [k.path for k in KeyDirectory().find(keys["rsa"].public)] == [keys["rsa"].public]
    assert KeyDirectory().find(keys["ecdsa"].public) == []


def test_unreadable_file_skipped(tmp_path):
    (tmp_path / "directory.pub").mkdir()
    assert KeyDirectory().find(tmp_path) == []


def test_binary_file_skipped(tmp_path):
    (tmp_path / "bad.pub").write_bytes(b"\xff\xfe")
    assert KeyDirectory().find(tmp_path) == []
    assert KeyDirectory().find(tmp_path / "bad.pub") == []


@pytest.fixture
def run(monkeypatch, capsys):
    def _run(*arguments, stdin: str = "", secrets=("pw", "pw")):
        monkeypatch.setattr(sys, "argv", ["secret-env", "dotenv", *map(str, arguments)])
        monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
        answers = iter(() if secrets is EOFError else secrets)

        def fake_getpass(prompt):
            if secrets is EOFError:
                raise EOFError
            return next(answers)

        monkeypatch.setattr(cli, "getpass", fake_getpass)
        code = __main__.main()
        return code, *capsys.readouterr()

    return _run


def test_choose_key_and_print_line(run, keys, engine):
    directory = keys["free"].public.parent
    # menu: 1 ed25519, 2 free, 3 rsa, 4 rsa_pem
    code, out, err = run(
        directory, "--engine", engine, stdin="9\nx\n2\nMDP\n", secrets=("my pass", "my pass")
    )
    assert code == 0
    name, _, value = out.rstrip("\n").partition("=")
    assert (name, out.count("\n")) == ("MDP", 1)
    assert value.isascii()
    assert decrypt(value, keys["free"].private, engine=engine) == "my pass"
    assert "free.pub  ssh-ed25519  SHA256:" in err
    assert "Invalid choice." in err


def test_single_key_is_selected_without_asking(run, keys):
    code, out, err = run(keys["free"].public, "--name", "MDP")
    assert code == 0
    assert out.startswith("MDP=")
    assert "Public key [" not in err


@pytest.mark.parametrize(
    ("args", "stdin", "secrets", "message"),
    [
        (("{dir}",), "1\nA B\n", ("x", "x"), "invalid variable name"),
        (("{dir}",), "1\nMDP\n", ("x", "y"), "differ"),
        (("{dir}",), "1\nMDP\n", ("", ""), "empty text"),
        (("{dir}",), "", ("x", "x"), "standard input is closed"),
        (("{empty}",), "", ("x", "x"), "no public key found"),
        (("{missing}",), "", ("x", "x"), "location not found"),
        ((), "", ("x", "x"), "LOCATION"),
        (("{dir}", "--name", "MDP"), "1\n", EOFError, "terminal is needed"),
    ],
)
def test_failures_keep_standard_output_clean(run, keys, tmp_path, args, stdin, secrets, message):
    (tmp_path / "empty").mkdir()
    fill = {
        "{dir}": keys["free"].public.parent,
        "{empty}": tmp_path / "empty",
        "{missing}": tmp_path / "missing",
    }
    code, out, err = run(*(fill.get(a, a) for a in args), stdin=stdin, secrets=secrets)
    assert (code, out) == (1, "")  # nothing, not even "false", can end up in the .env
    assert err.count("secret-env: ") == 1
    assert message in err
