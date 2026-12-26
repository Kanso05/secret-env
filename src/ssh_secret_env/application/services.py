"""Use cases: transform a text, then feed a variable with it."""

import base64
import re
from pathlib import Path

from ..domain.keys import PublicKey
from ..domain.model import PassphraseRequired, SecretError, VariableName, check_text
from ..domain.table import format_table, parse_table
from .ports import Engine, EnvFiles, Environment, KeyCatalog, PassphraseSource


class SecretService:
    """Encrypts a text into a single-line base64 value, and the reverse.

    A value to decrypt is either a plain base64 value, or a table "ID:VALUE,ID:VALUE" with one
    value per key: the one whose ID is the key_id of the private key is decrypted.
    """

    def __init__(self, engine: Engine, passphrase: PassphraseSource, catalog: KeyCatalog) -> None:
        self._engine = engine
        self._passphrase = passphrase
        self._catalog = catalog

    def encrypt(self, text: str, public_key: Path) -> str:
        try:
            plain = check_text(text).encode()
        except UnicodeEncodeError:
            raise SecretError("the text is not valid UTF-8") from None
        return self.encrypt_bytes(plain, public_key)

    def encrypt_bytes(self, plain: bytes, public_key: Path) -> str:
        """Same as encrypt, for any content: a file may be binary or empty."""
        # A single line: also usable in a .env file or in CI.
        return base64.b64encode(self._engine.encrypt(plain, public_key)).decode()

    def decrypt(self, text: str, private_key: Path) -> str:
        text = check_text(text)
        table = parse_table(text)
        if table is None:
            plain = self._decrypt_any([_decode(text)], private_key)
        else:
            plain = self._decrypt_any(self._candidates(table, private_key), private_key)
        try:
            return check_text(plain.decode())
        except UnicodeDecodeError:
            raise SecretError("the decrypted content is not valid UTF-8") from None

    def _candidates(self, table: dict[str, str], private_key: Path) -> list[bytes]:
        """The values of a table to try with a private key, the matching one only if known."""
        key_id = self._catalog.private_key_id(private_key)
        if key_id is None:  # a format that does not show its public key: try every value
            return [_decode(value) for value in table.values()]
        if key_id not in table:
            raise SecretError(
                f"no value for this key (id {key_id}); the table holds: {', '.join(table)}"
            )
        return [_decode(table[key_id])]

    def _decrypt_any(self, ciphers: list[bytes], private_key: Path) -> bytes:
        passphrase = None  # asked at most once, even if several values are tried
        error = SecretError("nothing to decrypt")
        for cipher in ciphers:
            try:
                try:
                    return self._engine.decrypt(cipher, private_key, passphrase)
                except PassphraseRequired:
                    passphrase = self._passphrase.get()
                    return self._engine.decrypt(cipher, private_key, passphrase)
            except SecretError as failure:
                error = failure
        raise error


class VariableService:
    """Puts the result into an environment variable."""

    def __init__(self, secrets: SecretService, environment: Environment) -> None:
        self._secrets = secrets
        self._environment = environment

    def encrypt(self, name: VariableName, text: str, public_key: Path) -> None:
        self._environment.set(name, self._secrets.encrypt(text, public_key))

    def decrypt(self, name: VariableName, text: str, private_key: Path) -> None:
        self._environment.set(name, self._secrets.decrypt(text, private_key))


class DotenvService:
    """Builds the line to append to a .env file, with a key picked from a location."""

    def __init__(self, secrets: SecretService, catalog: KeyCatalog, env_files: EnvFiles) -> None:
        self._secrets = secrets
        self._catalog = catalog
        self._env_files = env_files

    def find_keys(self, location: Path) -> list[PublicKey]:
        keys = self._catalog.find(location)
        if not keys:
            raise SecretError(f"no public key found in {location}: Ed25519 or RSA expected")
        return keys

    def line(self, name: VariableName, text: str, key: PublicKey) -> str:
        # base64 only holds letters, digits, "+", "/" and "=": safe without quotes in a .env.
        return f"{name.value}={self._secrets.encrypt(text, key.path)}"

    def update_file(
        self, path: Path, name: VariableName, text: str, key: PublicKey, *, force: bool = False
    ) -> tuple[bool, int]:
        """Adds or replaces the value of one key in the table held by a variable of a .env file.

        The other keys' values stay as they are: they cannot be rebuilt without their secrets.
        Returns whether the key already had a value, and the number of values now in the table.
        """
        value = self._secrets.encrypt(text, key.path)
        entries: dict[str, str] = {}
        current = self._env_files.get(path, name)
        if current:
            table = parse_table(current)
            if table is not None:
                entries = table
            elif not force:
                raise SecretError(
                    f"{name.value} holds a single value, not a table: use --force to replace it"
                )
        replaced = key.key_id in entries
        entries[key.key_id] = value
        self._env_files.set(path, name, format_table(entries))
        return replaced, len(entries)


def _decode(text: str) -> bytes:
    # Also tolerates the "-----BEGIN AGE ENCRYPTED FILE-----" format.
    compact = re.sub(r"-----[A-Z ]+-----|\s", "", text)
    try:
        return base64.b64decode(compact, validate=True)
    except ValueError:
        raise SecretError("the text to decrypt is not valid base64") from None
