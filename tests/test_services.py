"""The core, tested with fake adapters."""

import base64
from pathlib import Path

import pytest

from ssh_secret_env.application.services import DotenvService, SecretService, VariableService
from ssh_secret_env.domain.keys import PublicKey
from ssh_secret_env.domain.model import PassphraseRequired, SecretError, VariableName
from ssh_secret_env.domain.table import parse_table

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


class FakeCatalog:
    """Knows the id of a private key only if told so."""

    def __init__(self, ids: dict[Path, str | None] | None = None) -> None:
        self.ids = ids or {}

    def find(self, location):
        return []

    def private_key_id(self, private_key):
        return self.ids.get(private_key)


class FakeEnvironment(dict):
    def set(self, name, value):
        self[name.value] = value


@pytest.mark.parametrize("protected", [False, True])
def test_round_trip_and_passphrase_requested_when_needed(protected):
    passphrase = FakePassphrase()
    service = SecretService(FakeEngine(protected), passphrase, FakeCatalog())

    value = service.encrypt("été\n2 lines", KEY)

    assert "\n" not in value
    assert service.decrypt(value, KEY) == "été\n2 lines"
    assert passphrase.requests == int(protected)


def test_variable_set_only_on_success():
    env = FakeEnvironment()
    service = VariableService(SecretService(FakeEngine(), FakePassphrase(), FakeCatalog()), env)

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
        SecretService(FakeEngine(), FakePassphrase(), FakeCatalog()).encrypt(text, KEY)


@pytest.mark.parametrize("text", ["", "not base64 !", "é", "/w=="])
def test_encrypted_text_rejected(text):
    with pytest.raises(SecretError):
        SecretService(FakeEngine(), FakePassphrase(), FakeCatalog()).decrypt(text, KEY)


# ---- one value per key ----------------------------------------------------------------

ID_A, ID_B = "A" * 27, "B" * 27


class StrictEngine(FakeEngine):
    """Decrypts only what was encrypted for the key it is given, like a real engine."""

    def __init__(self, protected=False):
        super().__init__(protected)
        self.attempts = []

    def decrypt(self, cipher, private_key, passphrase):
        self.attempts.append(cipher)
        if self.protected and passphrase is None:
            raise PassphraseRequired
        if not cipher.startswith(b"!"):  # "!" marks what the fake private key can read
            raise SecretError("decryption failed: wrong key")
        return cipher[1:][::-1]


def value_for(secret: str, readable: bool = True) -> str:
    return base64.b64encode((b"!" if readable else b"") + secret.encode()[::-1]).decode()


def test_the_value_of_the_key_is_chosen_by_its_id():
    engine = StrictEngine()
    table = f"{ID_A}:{value_for('a', readable=False)},{ID_B}:{value_for('b')}"
    service = SecretService(engine, FakePassphrase(), FakeCatalog({KEY: ID_B}))
    assert service.decrypt(table, KEY) == "b"
    assert len(engine.attempts) == 1  # the other value is not even tried


def test_unknown_id_names_the_ids_of_the_table():
    service = SecretService(StrictEngine(), FakePassphrase(), FakeCatalog({KEY: "C" * 27}))
    with pytest.raises(SecretError, match="no value for this key") as refusal:
        service.decrypt(f"{ID_A}:QUJD,{ID_B}:QUJD", KEY)
    assert "C" * 27 in str(refusal.value)
    assert ID_A in str(refusal.value)
    assert ID_B in str(refusal.value)


def test_without_an_id_every_value_is_tried_and_the_passphrase_asked_once():
    passphrase = FakePassphrase()
    engine = StrictEngine(protected=True)
    table = (
        f"{ID_A}:{value_for('a', readable=False)},"
        f"{'C' * 27}:{value_for('c', readable=False)},"
        f"{ID_B}:{value_for('b')}"
    )
    service = SecretService(engine, passphrase, FakeCatalog({KEY: None}))
    assert service.decrypt(table, KEY) == "b"
    assert passphrase.requests == 1


def test_without_an_id_and_no_readable_value_the_last_error_is_raised():
    service = SecretService(StrictEngine(), FakePassphrase(), FakeCatalog({KEY: None}))
    table = f"{ID_A}:{value_for('a', readable=False)},{ID_B}:{value_for('b', readable=False)}"
    with pytest.raises(SecretError, match="wrong key"):
        service.decrypt(table, KEY)


class FakeEnvFiles:
    def __init__(self, **values):
        self.values = values

    def get(self, path, name):
        return self.values.get(name.value)

    def set(self, path, name, value):
        self.values[name.value] = value


def update(env_files, secret, key, *, name="MDP", force=False):
    secrets = SecretService(FakeEngine(), FakePassphrase(), FakeCatalog())
    service = DotenvService(secrets, FakeCatalog(), env_files)
    return service.update_file(Path(".env"), VariableName(name), secret, key, force=force)


def public_key(key_id: str) -> PublicKey:
    return PublicKey(Path(f"{key_id[0]}.pub"), "ssh-ed25519", "SHA256:x", "", key_id)


def test_update_creates_adds_then_replaces_one_value():
    env_files = FakeEnvFiles()
    assert update(env_files, "one", public_key(ID_A)) == (False, 1)
    assert update(env_files, "two", public_key(ID_B)) == (False, 2)
    before = parse_table(env_files.values["MDP"])
    assert update(env_files, "three", public_key(ID_A)) == (True, 2)
    after = parse_table(env_files.values["MDP"])
    assert after[ID_B] == before[ID_B]  # the other server's value is untouched
    assert after[ID_A] != before[ID_A]
    assert list(after) == [ID_A, ID_B]  # and the order too


def test_update_does_not_touch_another_variable():
    env_files = FakeEnvFiles(OTHER="keep")
    update(env_files, "one", public_key(ID_A))
    assert env_files.values["OTHER"] == "keep"


def test_update_refuses_to_replace_a_single_value_without_force():
    env_files = FakeEnvFiles(MDP="QUJD")
    with pytest.raises(SecretError, match="--force"):
        update(env_files, "one", public_key(ID_A))
    assert env_files.values["MDP"] == "QUJD"
    assert update(env_files, "one", public_key(ID_A), force=True) == (False, 1)
    assert parse_table(env_files.values["MDP"]) is not None


def test_update_treats_an_empty_variable_as_missing():
    env_files = FakeEnvFiles(MDP="")
    assert update(env_files, "one", public_key(ID_A)) == (False, 1)
