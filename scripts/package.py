#!/usr/bin/env python3
"""Builds a self-contained Windows archive: secret-env.exe + an embedded Python + dependencies.

    python scripts/package.py [--output DIR]

Runs on Linux, macOS or Windows (needs network access and `pip`). Nothing Windows-specific is
executed: the Windows wheels are downloaded for the target platform, not installed.

Layout of the archive, relocatable (the .exe finds `python\\` next to itself):

    ssh-secret-env-<version>-windows-x64\\
        secret-env.exe        launcher, runs `python\\python.exe` on the library's entry point
        python\\               embedded CPython, with the library and every dependency
                              in python\\Lib\\site-packages
        README.txt

A virtual environment is not used: it records the absolute path of its Python in pyvenv.cfg and
stops working once the folder is moved or unzipped elsewhere. `python\\Lib\\site-packages` plays the
same isolating role and stays relocatable.

Environment overrides: PYTHON_VERSION, PBS_RELEASE (python-build-standalone tag).
"""

import argparse
import hashlib
import io
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

PYTHON_VERSION = os.environ.get("PYTHON_VERSION", "3.13.18")
PBS_RELEASE = os.environ.get("PBS_RELEASE", "20261215")
TRIPLE = "x86_64-pc-windows-msvc"
EXTRAS = ("pyage", "keyring")
# Markers such as sys_platform == "win32" are evaluated on the building machine, not on the
# target: what Windows needs and a Linux build would skip is listed here.
WINDOWS_ONLY = ("pywin32-ctypes",)
# Not needed to run the library; removed to shrink the archive.
TRIMMED = ("include", "libs", "tcl", "Lib/test", "Lib/idlelib", "Lib/turtledemo", "Lib/tkinter")

ENTRY_POINT = "import sys\nfrom ssh_secret_env.__main__ import main\nsys.exit(main())\n"
# "<launcher_dir>" is replaced by the folder of the .exe when it starts.
SHEBANG = b"#!<launcher_dir>\\python\\python.exe\r\n"

ROOT = Path(__file__).resolve().parent.parent
BASE_URL = f"https://github.com/astral-sh/python-build-standalone/releases/download/{PBS_RELEASE}"


def log(message: str) -> None:
    print(f"==> {message}", file=sys.stderr, flush=True)


def download(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as response:
        return response.read()


def fetch_python(destination: Path) -> None:
    """Downloads the embedded Windows Python, checks its SHA256 and extracts it."""
    archive = f"cpython-{PYTHON_VERSION}+{PBS_RELEASE}-{TRIPLE}-install_only.tar.gz"
    log(f"downloading {archive}")
    data = download(f"{BASE_URL}/{archive.replace('+', '%2B')}")
    sums = download(f"{BASE_URL}/SHA256SUMS").decode()
    expected = next((line.split()[0] for line in sums.splitlines() if line.endswith(archive)), "")
    if not expected:
        raise SystemExit(f"no checksum published for {archive}")
    if hashlib.sha256(data).hexdigest() != expected:
        raise SystemExit(f"checksum mismatch for {archive}")
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        tar.extractall(destination, filter="data")


def trim(python: Path) -> None:
    for name in TRIMMED:
        shutil.rmtree(python / name, ignore_errors=True)
    for debug_file in python.rglob("*.pdb"):
        debug_file.unlink()


def build_wheel(work: Path) -> Path:
    log("building the library wheel")
    subprocess.run(
        [sys.executable, "-m", "pip", "wheel", "--quiet", "--no-deps", "-w", str(work), str(ROOT)],
        check=True,
    )
    return next(work.glob("ssh_secret_env-*.whl"))


def install_dependencies(wheel: Path, python: Path) -> None:
    log("installing the Windows dependencies")
    major_minor = "".join(PYTHON_VERSION.split(".")[:2])
    extras = ",".join(EXTRAS)
    subprocess.run(
        [
            sys.executable, "-m", "pip", "install", "--quiet", "--no-compile",
            "--target", str(python / "Lib" / "site-packages"),
            "--platform", "win_amd64",
            "--python-version", PYTHON_VERSION.rpartition(".")[0],
            "--implementation", "cp",
            "--abi", f"cp{major_minor}",
            "--only-binary=:all:",
            f"{wheel}[{extras}]", *WINDOWS_ONLY,
        ],
        check=True,
    )  # fmt: skip


def build_launcher() -> bytes:
    """secret-env.exe: a pip/distlib console launcher followed by a shebang and a zipped script."""
    import pip._vendor.distlib as distlib

    launcher = (Path(distlib.__file__).parent / "t64.exe").read_bytes()
    script = io.BytesIO()
    with zipfile.ZipFile(script, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("__main__.py", ENTRY_POINT)
    return launcher + SHEBANG + script.getvalue()


def write_archive(folder: Path, target: Path) -> None:
    log(f"writing {target}")
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in sorted(folder.rglob("*")):
            if path.is_file():
                archive.write(path, Path(folder.name) / path.relative_to(folder))


def check(folder: Path) -> None:
    site = folder / "python" / "Lib" / "site-packages"
    required = ["ssh_secret_env/__main__.py", "pyrage", "cryptography", "age", "keyring"]
    missing = [name for name in required if not (site / name).exists()]
    if missing or not (folder / "python" / "python.exe").is_file():
        raise SystemExit(f"incomplete archive, missing: {missing or 'python.exe'}")
    if not any(site.glob("pyrage/*.pyd")):
        raise SystemExit("pyrage has no Windows binary: wrong platform wheel")


README = """secret-env {version} (Windows x64)

Nothing to install: unzip anywhere and run

    secret-env.exe --help

The folder is self-contained (embedded Python {python} and every dependency). Keep
secret-env.exe and the python\\ folder together; the folder can be moved or copied.

    secret-env.exe encrypt MDP %USERPROFILE%\\.ssh\\id_ed25519.pub
    secret-env.exe decrypt --shell powershell MDP_PLAIN %USERPROFILE%\\.ssh\\id_ed25519 <value>
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--output", type=Path, default=ROOT / "dist", help="default: dist/")
    output = parser.parse_args().output
    output.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="secret-env-package-") as temporary:
        work = Path(temporary)
        wheel = build_wheel(work)
        version = wheel.name.split("-")[1]
        name = f"ssh-secret-env-{version}-windows-x64"
        folder = work / name
        folder.mkdir()

        fetch_python(folder)
        python = folder / "python"
        trim(python)
        install_dependencies(wheel, python)

        (folder / "secret-env.exe").write_bytes(build_launcher())
        (folder / "README.txt").write_text(
            README.format(version=version, python=PYTHON_VERSION), encoding="utf-8", newline="\r\n"
        )
        licence = ROOT / "LICENSE"
        if licence.is_file():
            shutil.copy(licence, folder / "LICENSE")
        check(folder)

        target = output / f"{name}.zip"
        write_archive(folder, target)

    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    (output / f"{target.name}.sha256").write_text(f"{digest}  {target.name}\n", encoding="ascii")
    log(f"{target} ({target.stat().st_size / 1_048_576:.1f} MiB, sha256 {digest[:12]}...)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
