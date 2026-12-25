"""The core, tested with fake adapters."""

from pathlib import Path

import pytest

from ssh_secret_env.application.services import SecretService, VariableService
from ssh_secret_env.domain.model import PassphraseRequired, SecretError, VariableName

KEY = Path("unused")


class FakeEngine:
    def __init__(self, protected: bool = False) -> None:
        self.protected = protected

    def encrypt(self, plain, public_key):
        return plain[::-1]

    def decrypt(self, cipher, private_key, passphrase):
        if self.protected and passphrase is None:
            raise PassphraseRequired
        return cipher[::-1]


class FakePassphrase:
    requests = 0

    def get(self):
        self.requests += 1
        return b"passphrase"


class FakeEnvironment(dict):
    def set(self, name, value):
        self[name.value] = value


@pytest.mark.parametrize("protected", [False, True])
def test_round_trip_and_passphrase_requested_when_needed(protected):
    passphrase = FakePassphrase()
    service = SecretService(FakeEngine(protected), passphrase)

    value = service.encrypt("été\n2 lines", KEY)

    assert "\n" not in value
    assert service.decrypt(value, KEY) == "été\n2 lines"
    assert passphrase.requests == int(protected)


def test_variable_set_only_on_success():
    env = FakeEnvironment()
    service = VariableService(SecretService(FakeEngine(), FakePassphrase()), env)

    service.encrypt(VariableName("MDP"), "secret", KEY)
    service.decrypt(VariableName("PLAIN"), env["MDP"], KEY)
    with pytest.raises(SecretError):
        service.decrypt(VariableName("PLAIN"), "not base64 !", KEY)

    assert env["PLAIN"] == "secret"


@pytest.mark.parametrize("name", ["", "1X", "A-B", "A B", "A;id", "A=1", "A\n", "É"])
def test_invalid_name(name):
    with pytest.raises(SecretError, match="invalid variable name"):
        VariableName(name)


@pytest.mark.parametrize("text", ["", "a\0b", "\udce9"])
def test_plain_text_rejected(text):
    with pytest.raises(SecretError):
        SecretService(FakeEngine(), FakePassphrase()).encrypt(text, KEY)


@pytest.mark.parametrize("text", ["", "not base64 !", "é", "/w=="])
def test_encrypted_text_rejected(text):
    with pytest.raises(SecretError):
        SecretService(FakeEngine(), FakePassphrase()).decrypt(text, KEY)
