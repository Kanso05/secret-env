"""Input adapter: command line and standard input."""

import argparse
import sys
import warnings
from collections.abc import Sequence
from getpass import GetPassWarning, getpass
from pathlib import Path
from typing import NoReturn

from ...application.services import DotenvService, SecretService, VariableService
from ...domain.keys import PublicKey
from ...domain.model import SecretError, VariableName

EXAMPLES = """\
examples:
  eval "$(secret-env encrypt MDP ~/.ssh/id_ed25519.pub 'my secret')"
  eval "$(secret-env encrypt MDP ~/.ssh/id_ed25519.pub < secret.txt)"
  eval "$(secret-env decrypt MDP_PLAIN ~/.ssh/id_ed25519 "$MDP")"
  eval "$(secret-env decrypt --keyring MDP_PLAIN ~/.ssh/id_ed25519 "$MDP")"
  secret-env dotenv ~/.ssh >> .env
  secret-env encrypt-file report.pdf ~/.ssh/id_ed25519.pub
  printf '%s\n' "$secret" | secret-env dotenv ~/.ssh --key id_ed25519.pub --name MDP >> .env
"""


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise SecretError(f"{message}\n{self.format_usage().rstrip()}")


def parse(
    engines: Sequence[str], default_engine: str, shells: Sequence[str], default_shell: str
) -> argparse.Namespace:
    engine = _Parser(add_help=False)
    engine.add_argument(
        "--engine", choices=engines, default=default_engine, help="default: %(default)s"
    )
    common = _Parser(add_help=False, parents=[engine])
    common.add_argument(
        "--shell",
        choices=shells,
        default=default_shell,
        help="syntax of the instruction produced (default: %(default)s)",
    )

    parser = _Parser(
        prog="secret-env",
        description="Sets an environment variable to an encrypted or decrypted text.",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    actions = parser.add_subparsers(dest="action", required=True, metavar="ACTION")
    encrypt = actions.add_parser(
        "encrypt", parents=[common], help="encrypts with an SSH public key"
    )
    decrypt = actions.add_parser(
        "decrypt", parents=[common], help="decrypts with an SSH private key"
    )
    for action, key in ((encrypt, "PUBLIC_KEY"), (decrypt, "PRIVATE_KEY")):
        action.add_argument("name", metavar="NAME", help="variable to set")
        action.add_argument("key", metavar=key, type=_file, help="path of the key")
        action.add_argument("text", metavar="TEXT", nargs="?", help="default: standard input")
    source = decrypt.add_mutually_exclusive_group()
    source.add_argument(
        "--passphrase-file",
        type=Path,
        metavar="FILE",
        help="reads the passphrase from a file instead of the terminal",
    )
    source.add_argument(
        "--keyring",
        action="store_true",
        help=(
            "reads the passphrase from the system keystore (service 'secret-env'), "
            "stored with: keyring set secret-env ENTRY"
        ),
    )
    decrypt.add_argument(
        "--keyring-entry",
        metavar="ENTRY",
        help="with --keyring, the keystore entry (default: the private key file name)",
    )
    encrypt_file = actions.add_parser(
        "encrypt-file",
        parents=[engine],
        help="encrypts a file with a public key into a base64 .b64 file",
        description=(
            "Encrypts FILE with PUBLIC_KEY and writes the result, base64-encoded on a single "
            "line, to FILE.b64 (or to --output). Any content is accepted, binary or empty. "
            "Decrypt with: base64 -d FILE.b64 | age -d -i PRIVATE_KEY"
        ),
    )
    encrypt_file.add_argument("source", metavar="FILE", type=_file, help="file to encrypt")
    encrypt_file.add_argument("key", metavar="PUBLIC_KEY", type=_file, help="path of the key")
    encrypt_file.add_argument(
        "-o", "--output", type=_path, metavar="OUTPUT", help="default: FILE.b64"
    )
    encrypt_file.add_argument(
        "--force", action="store_true", help="overwrite OUTPUT if it already exists"
    )
    dotenv = actions.add_parser(
        "dotenv",
        parents=[engine],
        help="picks a public key, asks for a secret, prints the .env line",
        description=(
            "Prints NAME=<base64> on standard output, to append with >> .env. With --update, "
            "adds the value for the chosen key to the table NAME holds in a .env file instead "
            "(ID:VALUE,ID:VALUE: one value per key). On a terminal, "
            "lists the public keys found in LOCATION, asks which one to use and asks for the "
            "secret (hidden input); the menu and the prompts go to standard error. Without "
            "a terminal, the secret is read from standard input and --name is required, "
            "as well as --key if LOCATION holds several keys."
        ),
    )
    dotenv.add_argument(
        "location",
        metavar="LOCATION",
        type=_location,
        help="a public key file, or a directory of .pub files (one key per file)",
    )
    dotenv.add_argument("--name", metavar="NAME", help="variable name (default: asked)")
    dotenv.add_argument(
        "--update",
        type=_path,
        metavar="ENV_FILE",
        help="adds or replaces the value of the chosen key in NAME's table, in this .env file",
    )
    dotenv.add_argument(
        "--force",
        action="store_true",
        help="with --update, replaces a NAME that holds a single value instead of a table",
    )
    dotenv.add_argument(
        "--key",
        metavar="KEY",
        help="public key to use: a number, a file name or a fingerprint (default: asked)",
    )
    args = parser.parse_args()
    if getattr(args, "keyring_entry", None) and not args.keyring:
        decrypt.error("--keyring-entry requires --keyring")
    return args


def run(args: argparse.Namespace, service: VariableService) -> None:
    action = service.encrypt if args.action == "encrypt" else service.decrypt
    action(VariableName(args.name), _read_text(args.text), args.key)


def run_encrypt_file(args: argparse.Namespace, service: SecretService) -> None:
    target = args.output or args.source.with_name(args.source.name + ".b64")
    if target.resolve() == args.source.resolve():
        raise SecretError("the output would overwrite the file to encrypt")
    if target.exists() and not args.force:
        raise SecretError(f"{target} already exists: use --force to overwrite it")
    value = service.encrypt_bytes(args.source.read_bytes(), args.key)
    target.write_text(value + "\n", encoding="ascii")
    print(f"secret-env: wrote {target}", file=sys.stderr)


def run_dotenv(args: argparse.Namespace, service: DotenvService) -> None:
    """Interactive on a terminal; otherwise the secret comes from standard input.

    Without a terminal nothing can be asked: --key (if several keys) and --name are required.
    """
    interactive = sys.stdin.isatty()
    key = _choose(service.find_keys(args.location), args.key, interactive)
    if args.name:
        name = VariableName(args.name)
    elif interactive:
        name = VariableName(_ask("Variable name: "))
    else:
        raise SecretError("--name is required when the secret is read from standard input")
    if interactive:
        text = _ask_confirmed("Secret to encrypt (hidden input): ", "Confirm the secret: ")
    else:
        text = _read_stdin()
    if not args.update:
        print(service.line(name, text, key))
        return
    replaced, count = service.update_file(args.update, name, text, key, force=args.force)
    print(
        f"secret-env: {'replaced' if replaced else 'added'} the value of {key.path.name} in "
        f"{name.value} ({count} in the table) of {args.update}",
        file=sys.stderr,
    )


def _choose(keys: list[PublicKey], selector: str | None, interactive: bool) -> PublicKey:
    if selector:
        return _match(keys, selector)
    if interactive:
        for number, key in enumerate(keys, 1):
            print(f"{number}) {_describe(key)}", file=sys.stderr)
    if len(keys) == 1:
        return keys[0]
    if not interactive:
        raise SecretError(
            "several public keys found: choose one with --key "
            "(a number, a file name or a fingerprint)"
        )
    while True:
        answer = _ask(f"Public key [1-{len(keys)}]: ").strip()
        if answer.isdecimal() and 1 <= int(answer) <= len(keys):
            return keys[int(answer) - 1]
        print("Invalid choice.", file=sys.stderr)


def _match(keys: list[PublicKey], selector: str) -> PublicKey:
    for key in keys:
        if selector in (key.path.name, key.fingerprint):
            return key
    if selector.isdecimal() and 1 <= int(selector) <= len(keys):
        return keys[int(selector) - 1]
    raise SecretError(f"no public key matches {selector!r}")


def _describe(key: PublicKey) -> str:
    return f"{key.path.name}  {key.type}  {key.fingerprint}  {key.comment}"


def _ask_secret(prompt: str) -> str:
    with warnings.catch_warnings():
        # Without a terminal, getpass falls back to a visible prompt: refuse it.
        warnings.simplefilter("error", GetPassWarning)
        try:
            return getpass(prompt)
        except (GetPassWarning, EOFError):
            raise SecretError("a terminal is needed to type the secret without echo") from None


def _ask_confirmed(prompt: str, confirmation: str) -> str:
    """A secret typed twice: nothing is encrypted unless both entries are identical."""
    secret = _ask_secret(prompt)
    if _ask_secret(confirmation) != secret:
        raise SecretError("the two entries differ")
    return secret


def _ask(prompt: str) -> str:
    # Prompts go to standard error: standard output carries only the .env line.
    print(prompt, end="", file=sys.stderr, flush=True)
    try:
        return input()
    except EOFError:
        raise SecretError("no answer: standard input is closed") from None


def _location(value: str) -> Path:
    path = Path(value).expanduser()
    if not path.exists():
        raise argparse.ArgumentTypeError(f"location not found: {value}")
    return path


def _path(value: str) -> Path:
    return Path(value).expanduser()


def _file(value: str) -> Path:
    path = Path(value).expanduser()
    if not path.is_file():
        raise argparse.ArgumentTypeError(f"file not found: {value}")
    return path


def _read_text(argument: str | None) -> str:
    if argument is not None:
        return argument
    if sys.stdin.isatty():
        return _ask_confirmed("Text (hidden input): ", "Confirm the text: ")
    return _read_stdin()


def _read_stdin() -> str:
    try:
        text = sys.stdin.buffer.read().decode()
    except UnicodeDecodeError:
        raise SecretError("standard input is not valid UTF-8") from None
    # Strips the single trailing newline added by echo or by an editor.
    return text.removesuffix("\n").removesuffix("\r")
