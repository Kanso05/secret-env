"""Output adapter: public keys found on the file system."""

from pathlib import Path

from ...domain.keys import PublicKey, parse_public_key, private_key_id


class KeyDirectory:
    """A location is either one public key file, or a directory of `.pub` files."""

    def find(self, location: Path) -> list[PublicKey]:
        if not location.is_dir():
            return _read(location)
        keys = []
        for file in sorted(location.glob("*.pub")):
            try:
                keys += _read(file)
            except (OSError, UnicodeDecodeError):
                continue  # unreadable files are skipped, not fatal
        return keys

    def private_key_id(self, private_key: Path) -> str | None:
        try:
            return private_key_id(private_key.read_text(encoding="utf-8"))
        except UnicodeDecodeError:
            return None


def _read(file: Path) -> list[PublicKey]:
    try:
        text = file.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return []
    key = parse_public_key(file, text)
    return [key] if key else []
