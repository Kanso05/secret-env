"""Engine selection, shared by the Python API and the command line."""

from .application.ports import Engine
from .domain.model import SecretError

ENGINES = ("pyrage", "pyage")
# Public contract: changing it would make already encrypted values unreadable.
DEFAULT_ENGINE = "pyrage"


def create_engine(name: str) -> Engine:
    if name == "pyrage":
        from .adapters.outbound.engine_pyrage import PyrageEngine

        return PyrageEngine()
    if name == "pyage":
        try:
            from .adapters.outbound.engine_pyage import PyageEngine
        except ModuleNotFoundError as error:
            raise SecretError(
                "pyage engine missing: pip install 'ssh-secret-env[pyage]'"
            ) from error
        except ImportError as error:
            # pyage imports types that cryptography has deprecated and may remove.
            raise SecretError(
                f"pyage engine unusable with the installed versions: {error}"
            ) from error
        return PyageEngine()
    raise ValueError(f"unknown engine: {name!r}; choices: {', '.join(ENGINES)}")
