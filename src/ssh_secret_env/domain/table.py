"""Values per key: one variable holds "ID:VALUE" entries separated by commas.

The ID is the key_id of a public key, the VALUE an encrypted base64 value. Neither contains
":" or ",", so the whole line needs no quote in a .env file, in Docker or in a shell.
A value without ":" is a plain value, not a table.
"""

import re

from .model import SecretError

_ID = re.compile(r"[A-Za-z0-9+/]{27}")
_VALUE = re.compile(r"[A-Za-z0-9+/]+={0,2}")


def parse_table(text: str) -> dict[str, str] | None:
    """The entries of a table; None for a plain value."""
    text = text.strip()
    if ":" not in text:
        return None
    entries: dict[str, str] = {}
    for item in text.split(","):
        entry_id, _, value = item.partition(":")
        if not _ID.fullmatch(entry_id) or not _VALUE.fullmatch(value):
            raise SecretError(f"malformed table entry: {item[:40]!r}")
        if entry_id in entries:
            raise SecretError(f"duplicate table entry for key {entry_id}")
        entries[entry_id] = value
    return entries


def format_table(entries: dict[str, str]) -> str:
    return ",".join(f"{entry_id}:{value}" for entry_id, value in entries.items())
