"""The secret-env command: composes the core for command-line use."""

import argparse
import sys
import traceback

from .adapters.inbound import cli
from .adapters.outbound.export_shell import DEFAULT_SHELL, EXPORTS
from .adapters.outbound.key_directory import KeyDirectory
from .adapters.outbound.passphrase import FilePassphrase, SuppliedPassphrase, TerminalPassphrase
from .application.ports import PassphraseSource
from .application.services import DotenvService, SecretService, VariableService
from .composition import DEFAULT_ENGINE, ENGINES, create_engine
from .domain.model import SecretError


def main() -> int:
    # A trailing "\r" (Windows) would be taken into the value by Git Bash.
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")  # type: ignore[union-attr]
    export = None
    # With dotenv, standard output carries only the .env line: no failure instruction.
    dotenv = sys.argv[1:2] == ["dotenv"]
    try:
        args = cli.parse(ENGINES, DEFAULT_ENGINE, tuple(EXPORTS), DEFAULT_SHELL)
        if dotenv:
            secrets = SecretService(create_engine(args.engine), SuppliedPassphrase(None))
            cli.run_dotenv(args, DotenvService(secrets, KeyDirectory()))
            return 0
        export = EXPORTS[args.shell]()
        export.check_output()
        secrets = SecretService(create_engine(args.engine), _passphrase(args))
        cli.run(args, VariableService(secrets, export))
        return 0
    except (SecretError, OSError) as error:
        print(f"secret-env: {error}", file=sys.stderr)
    except KeyboardInterrupt:
        print("\nsecret-env: interrupted", file=sys.stderr)
    except Exception:  # noqa: BLE001 - unexpected: full traceback, then failure signalled to the shell
        traceback.print_exc()
    if not dotenv:
        (export or EXPORTS[DEFAULT_SHELL]()).report_failure()
    return 1


def _passphrase(args: argparse.Namespace) -> PassphraseSource:
    file = getattr(args, "passphrase_file", None)
    return FilePassphrase(file) if file else TerminalPassphrase()


if __name__ == "__main__":
    sys.exit(main())
