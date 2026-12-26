"""Input adapter: command line and standard input."""

import argparse
import sys
import warnings
from collections.abc import Sequence
from getpass import GetPassWarning, getpass
from pathlib import Path
from typing import NoReturn

from ...application.services import DotenvService, VariableService
from ...domain.keys import PublicKey
from ...domain.model import SecretError, VariableName

EXAMPLES = """\
examples:
  eval "$(secret-env encrypt MDP ~/.ssh/id_ed25519.pub 'my secret')"
  eval "$(secret-env encrypt MDP ~/.ssh/id_ed25519.pub < secret.txt)"
  eval "$(secret-env decrypt MDP_PLAIN ~/.ssh/id_ed25519 "$MDP")"
  secret-env dotenv ~/.ssh >> .env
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
    decrypt.add_argument(
        "--passphrase-file",
        type=Path,
        metavar="FILE",
        help="reads the passphrase from a file instead of the terminal",
    )
    dotenv = actions.add_parser(
        "dotenv",
        parents=[engine],
        help="picks a public key, asks for a secret, prints the .env line",
        description=(
            "Lists the public keys found in LOCATION, asks which one to use, asks for a "
            "secret (hidden input) and prints NAME=<base64> on standard output. The menu "
            "and the prompts go to standard error, so the line can be appended with >> .env."
        ),
    )
    dotenv.add_argument(
        "location",
        metavar="LOCATION",
        type=_location,
        help="a public key file, or a directory of .pub files (one key per file)",
    )
    dotenv.add_argument("--name", metavar="NAME", help="variable name (default: asked)")
    return parser.parse_args()


def run(args: argparse.Namespace, service: VariableService) -> None:
    action = service.encrypt if args.action == "encrypt" else service.decrypt
    action(VariableName(args.name), _read_text(args.text), args.key)


def run_dotenv(args: argparse.Namespace, service: DotenvService) -> None:
    key = _choose(service.find_keys(args.location))
    name = VariableName(args.name or _ask("Variable name: "))
    text = _ask_secret("Secret to encrypt (hidden input): ")
    if _ask_secret("Confirm the secret: ") != text:
        raise SecretError("the two entries differ")
    print(service.line(name, text, key))


def _choose(keys: list[PublicKey]) -> PublicKey:
    for number, key in enumerate(keys, 1):
        print(
            f"{number}) {key.path.name}  {key.type}  {key.fingerprint}  {key.comment}",
            file=sys.stderr,
        )
    if len(keys) == 1:
        return keys[0]
    while True:
        answer = _ask(f"Public key [1-{len(keys)}]: ").strip()
        if answer.isdecimal() and 1 <= int(answer) <= len(keys):
            return keys[int(answer) - 1]
        print("Invalid choice.", file=sys.stderr)


def _ask_secret(prompt: str) -> str:
    with warnings.catch_warnings():
        # Without a terminal, getpass falls back to a visible prompt: refuse it.
        warnings.simplefilter("error", GetPassWarning)
        try:
            return getpass(prompt)
        except (GetPassWarning, EOFError):
            raise SecretError("a terminal is needed to type the secret without echo") from None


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


def _file(value: str) -> Path:
    path = Path(value).expanduser()
    if not path.is_file():
        raise argparse.ArgumentTypeError(f"file not found: {value}")
    return path


def _read_text(argument: str | None) -> str:
    if argument is not None:
        return argument
    if sys.stdin.isatty():
        return getpass("Text (hidden input): ")
    try:
        text = sys.stdin.buffer.read().decode()
    except UnicodeDecodeError:
        raise SecretError("standard input is not valid UTF-8") from None
    # Strips the single trailing newline added by echo or by an editor.
    return text.removesuffix("\n").removesuffix("\r")
