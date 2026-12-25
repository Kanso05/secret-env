"""Output adapters: feed the variable into the calling shell.

A process cannot change its parent's environment. So we write to standard
output the instruction that the calling shell must evaluate.
"""

import base64
import os
import shlex
import sys
from abc import ABC, abstractmethod

from ...domain.model import SecretError, VariableName


class ExportShell(ABC):
    usage: str
    # Evaluating an empty output succeeds: without a failure instruction,
    # the error would go unnoticed.
    failure: str

    def check_output(self) -> None:
        if sys.stdout.isatty():
            raise SecretError(f"the variable must be set by the shell: {self.usage}")

    def report_failure(self) -> None:
        if not sys.stdout.isatty():
            print(self.failure)

    @abstractmethod
    def set(self, name: VariableName, value: str) -> None: ...


class ExportPosix(ExportShell):
    usage = 'eval "$(secret-env …)"'
    failure = "false"

    def set(self, name: VariableName, value: str) -> None:
        print(f"export {name.value}={shlex.quote(value)}")


class ExportPowerShell(ExportShell):
    usage = "secret-env … | Invoke-Expression"
    failure = "throw 'secret-env: failed'"

    def set(self, name: VariableName, value: str) -> None:
        # Pure ASCII instruction on one line: immune to typographic quotes,
        # line breaks and the console code page.
        encoded = base64.b64encode(value.encode()).decode()
        print(
            f"$env:{name.value} = [Text.Encoding]::UTF8.GetString("
            f"[Convert]::FromBase64String('{encoded}'))"
        )


EXPORTS: dict[str, type[ExportShell]] = {"posix": ExportPosix, "powershell": ExportPowerShell}
DEFAULT_SHELL = "powershell" if os.name == "nt" else "posix"
