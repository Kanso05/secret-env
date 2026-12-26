"""The dotenv command: pick a public key, type a secret, get the .env line."""

import io
import sys
from pathlib import Path

import pytest
from conftest import PASSPHRASE

from ssh_secret_env import __main__, decrypt
from ssh_secret_env.adapters.inbound import cli
from ssh_secret_env.adapters.outbound.key_directory import KeyDirectory
from ssh_secret_env.domain.keys import parse_public_key
from ssh_secret_env.domain.table import parse_table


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
    def _run(*arguments, stdin: bytes | str = "", tty: bool = False, secrets=("pw", "pw")):
        """tty=True simulates a terminal: questions are asked, the secret is typed."""
        data = stdin.encode() if isinstance(stdin, str) else stdin
        monkeypatch.setattr(sys, "argv", ["secret-env", "dotenv", *map(str, arguments)])
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))
        monkeypatch.setattr(sys.stdin, "isatty", lambda: tty)
        answers = iter(() if secrets is EOFError else secrets)

        def fake_getpass(prompt):
            if secrets is EOFError:
                raise EOFError
            return next(answers)

        monkeypatch.setattr(cli, "getpass", fake_getpass)
        code = __main__.main()
        return code, *capsys.readouterr()

    return _run


def parsed(output: str) -> tuple[str, str]:
    assert output.count("\n") == 1
    name, _, value = output.rstrip("\n").partition("=")
    return name, value


# ---- on a terminal -------------------------------------------------------------------


def test_choose_key_and_print_line(run, keys, engine):
    directory = keys["free"].public.parent
    # menu: 1 ed25519, 2 free, 3 rsa, 4 rsa_pem
    code, out, err = run(
        directory, "--engine", engine, stdin="9\nx\n2\nMDP\n", tty=True, secrets=("my pass",) * 2
    )
    name, value = parsed(out)
    assert (code, name) == (0, "MDP")
    assert value.isascii()
    assert decrypt(value, keys["free"].private, engine=engine) == "my pass"
    assert "free.pub  ssh-ed25519  SHA256:" in err
    assert "Invalid choice." in err


def test_single_key_is_selected_without_asking(run, keys):
    code, out, err = run(keys["free"].public, "--name", "MDP", tty=True)
    assert code == 0
    assert out.startswith("MDP=")
    assert "Public key [" not in err


def test_key_option_skips_the_menu_on_a_terminal(run, keys):
    directory = keys["free"].public.parent
    code, out, err = run(directory, "--key", "rsa.pub", "--name", "MDP", tty=True)
    assert code == 0
    assert decrypt(parsed(out)[1], keys["rsa"].private, passphrase=PASSPHRASE) == "pw"
    assert "1)" not in err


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
    code, out, err = run(*(fill.get(a, a) for a in args), stdin=stdin, tty=True, secrets=secrets)
    assert (code, out) == (1, "")  # nothing, not even "false", can end up in the .env
    assert err.count("secret-env: ") == 1
    assert message in err


# ---- without a terminal: the secret comes from standard input ---------------------------


@pytest.mark.parametrize(
    ("stdin", "expected"),
    [
        ("my pass", "my pass"),
        ("my pass\n", "my pass"),
        ("my pass\r\n", "my pass"),
        ("été 🔑\n2nd line\n", "été 🔑\n2nd line"),
    ],
)
def test_secret_read_from_standard_input(run, keys, engine, stdin, expected):
    code, out, err = run(keys["free"].public, "--name", "MDP", "--engine", engine, stdin=stdin)
    name, value = parsed(out)
    assert (code, name, err) == (0, "MDP", "")  # no menu, no prompt
    assert decrypt(value, keys["free"].private, engine=engine) == expected


@pytest.mark.parametrize("selector", ["rsa.pub", "3", "{fingerprint}"])
def test_key_chosen_with_an_option(run, keys, selector):
    directory = keys["free"].public.parent
    if selector == "{fingerprint}":
        selector = KeyDirectory().find(directory)[2].fingerprint
    code, out, err = run(directory, "--key", selector, "--name", "MDP", stdin="piped")
    assert (code, err) == (0, "")
    assert decrypt(parsed(out)[1], keys["rsa"].private, passphrase=PASSPHRASE) == "piped"


@pytest.mark.parametrize(
    ("args", "stdin", "message"),
    [
        (("{dir}", "--name", "MDP"), b"x", "several public keys found: choose one with --key"),
        (("{dir}", "--name", "MDP", "--key", "nope"), b"x", "no public key matches 'nope'"),
        (("{dir}", "--name", "MDP", "--key", "9"), b"x", "no public key matches '9'"),
        (("{one}",), b"x", "--name is required"),
        (("{one}", "--name", "A B"), b"x", "invalid variable name"),
        (("{one}", "--name", "MDP"), b"", "empty text"),
        (("{one}", "--name", "MDP"), b"\xff", "UTF-8"),
    ],
)
def test_failures_without_terminal_keep_standard_output_clean(run, keys, args, stdin, message):
    fill = {"{dir}": keys["free"].public.parent, "{one}": keys["free"].public}
    code, out, err = run(*(fill.get(a, a) for a in args), stdin=stdin)
    assert (code, out) == (1, "")
    assert err.count("secret-env: ") == 1
    assert message in err


# ---- --update: one value per key in a .env file -------------------------------------------


def value_of(env, name="MDP") -> str:
    (line,) = [x for x in env.read_text().splitlines() if x.startswith(f"{name}=")]
    return line.partition("=")[2]


def test_update_builds_a_table_one_server_at_a_time(run, keys, tmp_path):
    env = tmp_path / ".env"
    env.write_text("# my app\nA=1\n")
    directory = keys["free"].public.parent

    code, out, err = run(
        directory, "--key", "ed25519.pub", "--name", "MDP", "--update", env, stdin="prod pw"
    )
    assert (code, out) == (0, "")  # nothing on standard output: the file is edited
    assert "added the value of ed25519.pub in MDP (1 in the table)" in err

    code, out, err = run(
        directory, "--key", "rsa.pub", "--name", "MDP", "--update", env, stdin="staging pw"
    )
    assert (code, out) == (0, "")
    assert "(2 in the table)" in err

    assert env.read_text().startswith("# my app\nA=1\nMDP=")  # the rest of the file is kept
    table = value_of(env)
    assert decrypt(table, keys["ed25519"].private, passphrase=PASSPHRASE) == "prod pw"
    assert decrypt(table, keys["rsa"].private, passphrase=PASSPHRASE) == "staging pw"


def test_update_replaces_only_the_value_of_that_key(run, keys, tmp_path):
    env = tmp_path / ".env"
    directory = keys["free"].public.parent
    for key, secret in (("ed25519.pub", "one"), ("rsa.pub", "two")):
        run(directory, "--key", key, "--name", "MDP", "--update", env, stdin=secret)
    before = parse_table(value_of(env))

    code, _, err = run(
        directory, "--key", "ed25519.pub", "--name", "MDP", "--update", env, stdin="new"
    )

    after = parse_table(value_of(env))
    assert (code, "replaced the value of ed25519.pub" in err) == (0, True)
    assert list(after) == list(before)
    ids = list(before)
    assert (after[ids[0]] != before[ids[0]], after[ids[1]] == before[ids[1]]) == (True, True)
    assert decrypt(value_of(env), keys["ed25519"].private, passphrase=PASSPHRASE) == "new"
    assert decrypt(value_of(env), keys["rsa"].private, passphrase=PASSPHRASE) == "two"


def test_update_on_a_terminal_asks_and_edits_the_file(run, keys, tmp_path):
    env = tmp_path / ".env"
    code, out, _ = run(
        keys["free"].public, "--update", env, stdin="MDP\n", tty=True, secrets=("typed", "typed")
    )
    assert (code, out) == (0, "")
    assert decrypt(value_of(env), keys["free"].private) == "typed"


def test_update_refuses_a_single_value_unless_forced(run, keys, tmp_path):
    env = tmp_path / ".env"
    env.write_text("MDP=QUJD\n")
    args = (keys["free"].public, "--name", "MDP", "--update", env)

    code, out, err = run(*args, stdin="x")
    assert (code, out, env.read_text()) == (1, "", "MDP=QUJD\n")
    assert "--force" in err

    assert run(*args, "--force", stdin="x")[0] == 0
    assert decrypt(value_of(env), keys["free"].private) == "x"


def test_update_failure_leaves_the_file_and_standard_output_alone(run, keys, tmp_path):
    env = tmp_path / ".env"
    env.write_text("A=1\n")
    code, out, err = run(keys["free"].public, "--name", "MDP", "--update", env, stdin="")
    assert (code, out, env.read_text()) == (1, "", "A=1\n")
    assert "empty text" in err
