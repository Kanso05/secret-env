"""Business rules, with no technical dependency."""

import re
from dataclasses import dataclass


class SecretError(Exception):
    """Expected failure; the message is shown as is to the user."""


class PassphraseRequired(SecretError):
    """The private key is protected and no passphrase was supplied."""


@dataclass(frozen=True)
class VariableName:
    value: str

    def __post_init__(self) -> None:
        # The name is inserted into an instruction evaluated by the shell:
        # only a strict identifier prevents command injection.
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", self.value):
            raise SecretError(f"invalid variable name: {self.value!r}")


def check_text(text: str) -> str:
    """Rejects what an environment variable cannot usefully carry."""
    if not text:
        raise SecretError("empty text")
    if "\0" in text:
        raise SecretError("an environment variable cannot contain a null byte")
    return text
