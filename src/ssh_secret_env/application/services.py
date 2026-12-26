"""Use cases: transform a text, then feed a variable with it."""

import base64
import re
from pathlib import Path

from ..domain.keys import PublicKey
from ..domain.model import PassphraseRequired, SecretError, VariableName, check_text
from .ports import Engine, Environment, KeyCatalog, PassphraseSource


class SecretService:
    """Encrypts a text into a single-line base64 value, and the reverse."""

    def __init__(self, engine: Engine, passphrase: PassphraseSource) -> None:
        self._engine = engine
        self._passphrase = passphrase

    def encrypt(self, text: str, public_key: Path) -> str:
        try:
            plain = check_text(text).encode()
        except UnicodeEncodeError:
            raise SecretError("the text is not valid UTF-8") from None
        # A single line: also usable in a .env file or in CI.
        return base64.b64encode(self._engine.encrypt(plain, public_key)).decode()

    def decrypt(self, text: str, private_key: Path) -> str:
        cipher = _decode(check_text(text))
        try:
            plain = self._engine.decrypt(cipher, private_key, None)
        except PassphraseRequired:
            plain = self._engine.decrypt(cipher, private_key, self._passphrase.get())
        try:
            return check_text(plain.decode())
        except UnicodeDecodeError:
            raise SecretError("the decrypted content is not valid UTF-8") from None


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

    def __init__(self, secrets: SecretService, catalog: KeyCatalog) -> None:
        self._secrets = secrets
        self._catalog = catalog

    def find_keys(self, location: Path) -> list[PublicKey]:
        keys = self._catalog.find(location)
        if not keys:
            raise SecretError(f"no public key found in {location}: Ed25519 or RSA expected")
        return keys

    def line(self, name: VariableName, text: str, key: PublicKey) -> str:
        # base64 only holds letters, digits, "+", "/" and "=": safe without quotes in a .env.
        return f"{name.value}={self._secrets.encrypt(text, key.path)}"


def _decode(text: str) -> bytes:
    # Also tolerates the "-----BEGIN AGE ENCRYPTED FILE-----" format.
    compact = re.sub(r"-----[A-Z ]+-----|\s", "", text)
    try:
        return base64.b64decode(compact, validate=True)
    except ValueError:
        raise SecretError("the text to decrypt is not valid base64") from None
