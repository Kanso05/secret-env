"""Output adapter: reads and edits the variables of a .env file."""

import os
import re
import shutil
import tempfile
from pathlib import Path

from ...domain.model import SecretError, VariableName


class EnvFile:
    """Only the line of the variable changes: other lines, comments and line endings are kept."""

    def get(self, path: Path, name: VariableName) -> str | None:
        if not path.exists():
            return None
        lines = _read(path).split("\n")
        index = _find(lines, name)
        if index is None:
            return None
        value = _parse(lines[index], name)[1].strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        return value

    def set(self, path: Path, name: VariableName, value: str) -> None:
        text = _read(path) if path.exists() else ""
        newline = "\r\n" if "\r\n" in text else "\n"
        lines = text.split("\n")
        index = _find(lines, name)
        if index is None:
            line = f"{name.value}={value}{newline}"
            result = text + line if not text or text.endswith("\n") else text + newline + line
        else:
            prefix = _parse(lines[index], name)[0]
            carriage_return = "\r" if lines[index].endswith("\r") else ""
            lines[index] = f"{prefix}{name.value}={value}{carriage_return}"
            result = "\n".join(lines)
        _write(path, result)


def _pattern(name: VariableName) -> re.Pattern[str]:
    return re.compile(rf"(\s*(?:export\s+)?){re.escape(name.value)}\s*=(.*)")


def _parse(line: str, name: VariableName) -> tuple[str, str]:
    """The text before the name (indentation, export) and the text after the "=" sign."""
    found = _pattern(name).fullmatch(line.removesuffix("\r"))
    assert found  # only called on lines _find matched
    return found[1], found[2]


def _find(lines: list[str], name: VariableName) -> int | None:
    """The last definition wins, as with the dotenv libraries."""
    pattern = _pattern(name)
    matching = [i for i, line in enumerate(lines) if pattern.fullmatch(line.removesuffix("\r"))]
    return matching[-1] if matching else None


def _read(path: Path) -> str:
    try:
        return path.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        raise SecretError(f"{path} is not valid UTF-8") from None


def _write(path: Path, text: str) -> None:
    target = path.resolve()  # a symbolic link keeps pointing to its file
    handle, temporary = tempfile.mkstemp(dir=target.parent, prefix=".env-", suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="") as stream:
            stream.write(text)
        if target.exists():
            shutil.copymode(target, temporary)
        os.replace(temporary, target)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
