"""Dependency rule: the core knows neither the adapters nor third-party packages."""

import ast
import sys
from pathlib import Path

import pytest

import ssh_secret_env

ROOT = Path(ssh_secret_env.__file__).parent
ALLOWED_LAYERS = {"domain": {"domain"}, "application": {"domain", "application"}}


@pytest.mark.parametrize("layer", ALLOWED_LAYERS)
def test_the_core_only_depends_on_itself(layer):
    offenders = []
    for file in (ROOT / layer).glob("*.py"):
        for node in ast.walk(ast.parse(file.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                imports = [(0, alias.name) for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                imports = [(node.level, node.module or "")]
            else:
                continue
            for level, module in imports:
                head = module.partition(".")[0]
                allowed = {
                    0: head in sys.stdlib_module_names,
                    1: True,
                    2: head in ALLOWED_LAYERS[layer],
                }
                if not allowed.get(level, False):
                    offenders.append(f"{file.name}:{node.lineno} imports {module}")
    assert not offenders
