"""Editing one variable of a .env file without touching the rest."""

import os
import stat

import pytest

from ssh_secret_env.adapters.outbound.env_file import EnvFile
from ssh_secret_env.domain.model import SecretError, VariableName

MDP = VariableName("MDP")


@pytest.fixture
def env(tmp_path):
    return tmp_path / ".env"


def test_missing_file_and_missing_variable(env):
    assert EnvFile().get(env, MDP) is None
    env.write_text("OTHER=1\n")
    assert EnvFile().get(env, MDP) is None


def test_set_creates_the_file(env):
    EnvFile().set(env, MDP, "v")
    assert env.read_text() == "MDP=v\n"


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("A=1\n", "A=1\nMDP=new\n"),
        ("A=1", "A=1\nMDP=new\n"),  # no final newline
        ("A=1\r\nB=2\r\n", "A=1\r\nB=2\r\nMDP=new\r\n"),  # Windows endings are kept
        ("A=1\nMDP=old\nB=2\n", "A=1\nMDP=new\nB=2\n"),
        ("# comment\nexport MDP=old\n\nB=2\n", "# comment\nexport MDP=new\n\nB=2\n"),
        ("MDP='old'\r\nB=2\r\n", "MDP=new\r\nB=2\r\n"),
        ("MDP=1\nMDP=2\n", "MDP=1\nMDP=new\n"),  # the last definition wins
        ("MDP_OTHER=1\nXMDP=2\n", "MDP_OTHER=1\nXMDP=2\nMDP=new\n"),  # not a prefix match
    ],
)
def test_set(env, before, after):
    env.write_bytes(before.encode())
    EnvFile().set(env, MDP, "new")
    assert env.read_bytes() == after.encode()


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("MDP=abc", "abc"),
        ("MDP = abc ", "abc"),
        ('MDP="abc"', "abc"),
        ("MDP='abc'", "abc"),
        ("export MDP=abc\r", "abc"),
        ("MDP=", ""),
        ("MDP='", "'"),
    ],
)
def test_get(env, line, expected):
    env.write_bytes(f"A=1\n{line}\nB=2\n".encode())
    assert EnvFile().get(env, MDP) == expected


def test_not_utf8_is_refused_and_left_alone(env):
    env.write_bytes(b"A=\xff\n")
    for action in (lambda: EnvFile().get(env, MDP), lambda: EnvFile().set(env, MDP, "v")):
        with pytest.raises(SecretError, match="UTF-8"):
            action()
    assert env.read_bytes() == b"A=\xff\n"


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_permissions_are_kept_and_no_temporary_file_is_left(env):
    env.write_text("A=1\n")
    env.chmod(0o640)
    EnvFile().set(env, MDP, "v")
    assert stat.S_IMODE(env.stat().st_mode) == 0o640
    assert [p.name for p in env.parent.iterdir()] == [".env"]


@pytest.mark.skipif(os.name == "nt", reason="symbolic links")
def test_symbolic_link_is_kept(tmp_path):
    real = tmp_path / "real.env"
    real.write_text("A=1\n")
    link = tmp_path / ".env"
    link.symlink_to(real)
    EnvFile().set(link, MDP, "v")
    assert link.is_symlink()
    assert real.read_text() == "A=1\nMDP=v\n"


def test_failure_leaves_the_file_intact(env, monkeypatch):
    env.write_text("A=1\n")

    def explode(*_):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", explode)
    with pytest.raises(OSError, match="disk full"):
        EnvFile().set(env, MDP, "v")
    assert env.read_text() == "A=1\n"
    assert [p.name for p in env.parent.iterdir()] == [".env"]
