"""Command line, run inside the test process."""

import base64
import io
import re
import shlex
import sys

import pytest

from ssh_secret_env import __main__, decrypt, encrypt
from ssh_secret_env.adapters.inbound import cli

FAILURE = {"posix": "false\n", "powershell": "throw 'secret-env: failed'\n"}


@pytest.fixture
def launch(monkeypatch, capsys):
    def _launch(*arguments, stdin: bytes | None = b"") -> tuple[int, str, str]:
        """stdin=None simulates a keyboard."""
        monkeypatch.setattr(sys, "argv", ["secret-env", *map(str, arguments)])
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(stdin or b"")))
        monkeypatch.setattr(sys.stdin, "isatty", lambda: stdin is None)
        code = __main__.main()
        return code, *capsys.readouterr()

    return _launch


def exported_value(output: str, shell: str, name: str) -> str:
    if shell == "posix":
        keyword, assignment = shlex.split(output)
        assert keyword == "export"
        key, _, value = assignment.partition("=")
        assert key == name
        return value
    assert output.isascii()
    assert output.count("\n") == 1
    found = re.fullmatch(rf"\$env:{name} = .*FromBase64String\('(.*)'\)\)\n", output)
    return base64.b64decode(found[1]).decode()


@pytest.mark.parametrize("shell", ["posix", "powershell"])
def test_round_trip(launch, keys, passphrase_file, engine, shell):
    options = ("--shell", shell, "--engine", engine)
    text = "l'été ’“”\n2nd line"

    code, output, _ = launch("encrypt", *options, "MDP", keys["ed25519"].public, text)
    assert code == 0
    value = exported_value(output, shell, "MDP")

    code, output, _ = launch(
        "decrypt",
        *options,
        "--passphrase-file",
        passphrase_file,
        "PLAIN",
        keys["ed25519"].private,
        value,
    )
    assert code == 0
    assert exported_value(output, shell, "PLAIN") == text


@pytest.mark.parametrize(
    ("stdin", "expected"),
    [(b"abc", "abc"), (b"abc\n", "abc"), (b"abc\r\n", "abc"), (b"abc\n\n", "abc\n")],
)
def test_standard_input(launch, keys, monkeypatch, stdin, expected):
    received = []
    monkeypatch.setattr(cli.VariableService, "encrypt", lambda _, *args: received.append(args[1]))
    assert launch("encrypt", "MDP", keys["free"].public, stdin=stdin)[0] == 0
    assert received == [expected]


def test_hidden_input_when_no_text(launch, keys, monkeypatch):
    monkeypatch.setattr(cli, "getpass", lambda prompt: "typed")
    code, output, _ = launch("encrypt", "MDP", keys["free"].public, stdin=None)
    assert code == 0
    assert decrypt(exported_value(output, "posix", "MDP"), keys["free"].private) == "typed"


def test_hidden_input_must_be_confirmed(launch, keys, monkeypatch):
    answers = iter(["one", "two"])
    monkeypatch.setattr(cli, "getpass", lambda prompt: next(answers))
    monkeypatch.setattr(cli.VariableService, "encrypt", lambda *_: pytest.fail("must not encrypt"))
    _code, output, error = launch("encrypt", "MDP", keys["free"].public, stdin=None)
    assert "export" not in output
    assert "the two entries differ" in error


@pytest.mark.parametrize("shell", ["posix", "powershell"])
@pytest.mark.parametrize(
    ("arguments", "stdin", "message"),
    [
        (("decrypt", "PLAIN", "free", "zzz"), b"", "base64"),
        (("decrypt", "PLAIN", "free"), b"", "empty text"),
        (("encrypt", "PLAIN", "free.pub"), b"\xff", "UTF-8"),
        (("encrypt", "X;id", "free.pub", "abc"), b"", "invalid variable name"),
        (("encrypt", "X", "missing.pub", "abc"), b"", "file not found"),
        (("encrypt", "X"), b"", "PUBLIC_KEY"),
    ],
)
def test_failure_passed_to_the_shell(launch, keys, monkeypatch, shell, arguments, stdin, message):
    monkeypatch.setattr(__main__, "DEFAULT_SHELL", shell)
    monkeypatch.chdir(keys["free"].private.parent)
    code, output, error = launch(*arguments, stdin=stdin)
    assert (code, output) == (1, FAILURE[shell])
    assert error.startswith("secret-env: ")
    assert message in error


@pytest.mark.parametrize(
    ("exception", "message"),
    [(KeyboardInterrupt, "interrupted"), (RuntimeError, "Traceback")],
)
def test_interruption_and_unexpected_error(launch, keys, monkeypatch, exception, message):
    def fail(_):
        raise exception

    monkeypatch.setattr(__main__, "create_engine", fail)
    code, output, error = launch("encrypt", "X", keys["free"].public, "abc")
    assert (code, output) == (1, "false\n")
    assert message in error


def test_refused_without_eval(launch, keys, monkeypatch):
    """Run directly in a terminal, the command never prints the secret."""
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    value = encrypt("secret", keys["free"].public)
    code, output, error = launch("decrypt", "X", keys["free"].private, value)
    assert (code, output) == (1, "")
    assert "eval" in error


def test_help(launch):
    with pytest.raises(SystemExit) as end:
        launch("--help")
    assert end.value.code == 0
