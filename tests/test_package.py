"""The Windows archive: the launcher is built offline, the rest needs the network."""

import importlib.util
import io
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "package.py"


@pytest.fixture(scope="module")
def package():
    pytest.importorskip("pip._vendor.distlib")
    spec = importlib.util.spec_from_file_location("package", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_launcher_is_a_windows_executable_pointing_next_to_itself(package):
    exe = package.build_launcher()
    assert exe[:2] == b"MZ"
    assert package.SHEBANG in exe
    assert package.SHEBANG.startswith(b"#!<launcher_dir>\\python\\python.exe")


def test_launcher_carries_the_entry_point(package):
    exe = package.build_launcher()
    with zipfile.ZipFile(io.BytesIO(exe)) as archive:
        assert archive.read("__main__.py").decode() == package.ENTRY_POINT


def test_launcher_script_runs(package, tmp_path):
    """The zipped entry point is a valid program (the Windows loader itself is not tested)."""
    exe = tmp_path / "secret-env.exe"
    exe.write_bytes(package.build_launcher())
    result = subprocess.run(
        [sys.executable, str(exe), "--help"], capture_output=True, encoding="utf-8", check=False
    )
    assert result.returncode == 0
    assert "secret-env" in result.stdout
