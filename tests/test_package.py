"""The archives: the launchers are built offline, the rest needs the network."""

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
    exe = package.build_windows_launcher()
    assert exe[:2] == b"MZ"
    assert package.SHEBANG in exe
    assert package.SHEBANG.startswith(b"#!<launcher_dir>\\python\\python.exe")


def test_launcher_carries_the_entry_point(package):
    exe = package.build_windows_launcher()
    with zipfile.ZipFile(io.BytesIO(exe)) as archive:
        assert archive.read("__main__.py").decode() == package.ENTRY_POINT


def test_launcher_script_runs(package, tmp_path):
    """The zipped entry point is a valid program (the Windows loader itself is not tested)."""
    exe = tmp_path / "secret-env.exe"
    exe.write_bytes(package.build_windows_launcher())
    result = subprocess.run(
        [sys.executable, str(exe), "--help"], capture_output=True, encoding="utf-8", check=False
    )
    assert result.returncode == 0
    assert "secret-env" in result.stdout


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell required")
def test_posix_launcher_follows_links_and_runs_the_embedded_python(package, tmp_path):
    """Fake archive: the launcher must find python/ through a symbolic link."""
    target = package.TARGETS["linux-x64"]
    folder = tmp_path / "app dir"
    folder.mkdir()
    package.write_launcher(target, folder)
    (folder / "python" / "bin").mkdir(parents=True)
    interpreter = folder / "python" / "bin" / "python3"
    interpreter.write_text('#!/bin/sh\nprintf "%s|" "$@"\n')
    interpreter.chmod(0o755)
    link = tmp_path / "bin" / "secret-env"
    link.parent.mkdir()
    link.symlink_to(folder / "secret-env")

    result = subprocess.run([link, "decrypt", "a b"], capture_output=True, encoding="utf-8")
    assert result.stdout == "-s|-m|ssh_secret_env|decrypt|a b|"


def test_every_target_is_described(package):
    assert set(package.TARGETS) == {
        "windows-x64",
        "linux-x64",
        "linux-arm64",
        "macos-x64",
        "macos-arm64",
    }
    assert all(target.platforms for target in package.TARGETS.values())
