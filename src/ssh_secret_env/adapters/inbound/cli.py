"""Input adapter: command line and standard input."""

import argparse
import sys
from collections.abc import Sequence
from getpass import getpass
from pathlib import Path
from typing import NoReturn

from ...application.services import VariableService
from ...domain.model import SecretError, VariableName

EXAMPLES = """\
examples:
  eval "$(secret-env encrypt MDP ~/.ssh/id_ed25519.pub 'my secret')"
  eval "$(secret-env encrypt MDP ~/.ssh/id_ed25519.pub < secret.txt)"
  eval "$(secret-env decrypt MDP_PLAIN ~/.ssh/id_ed25519 "$MDP")"
"""


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise SecretError(f"{message}\n{self.format_usage().rstrip()}")


def parse(
    engines: Sequence[str], default_engine: str, shells: Sequence[str], default_shell: str
) -> argparse.Namespace:
    common = _Parser(add_help=False)
    common.add_argument(
        "--engine", choices=engines, default=default_engine, help="default: %(default)s"
    )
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
    return parser.parse_args()


def run(args: argparse.Namespace, service: VariableService) -> None:
    action = service.encrypt if args.action == "encrypt" else service.decrypt
    action(VariableName(args.name), _read_text(args.text), args.key)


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
