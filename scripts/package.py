#!/usr/bin/env python3
"""Builds self-contained archives: a launcher + an embedded Python + every dependency.

    python scripts/package.py [--target TARGET ...] [--output DIR]

Targets: windows-x64 (.zip), linux-x64, linux-arm64, macos-x64, macos-arm64 (.tar.gz).
Default: all of them. Runs on Linux, macOS or Windows (needs network access and `pip`). Nothing
of the target platform is executed: its Python is downloaded and its wheels are fetched for that
platform, not installed.

Layout of an archive, relocatable (the launcher finds `python/` next to itself):

    ssh-secret-env-<version>-<target>/
        secret-env[.exe]      launcher, runs the embedded Python on the library's entry point
        python/               embedded CPython, with the library and every dependency
                              in its site-packages
        README.txt

Windows: `secret-env.exe` is a pip/distlib console launcher. Linux and macOS: `secret-env` is a
small shell script that follows symbolic links, so it can be linked into a directory of the PATH.

A virtual environment is not used: it records the absolute path of its Python in pyvenv.cfg and
stops working once the folder is moved or unpacked elsewhere. The embedded Python's own
site-packages isolates the dependencies the same way and stays relocatable.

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
from dataclasses import dataclass
from pathlib import Path

PYTHON_VERSION = os.environ.get("PYTHON_VERSION", "3.13.18")
PBS_RELEASE = os.environ.get("PBS_RELEASE", "20261215")
EXTRAS = ("pyage", "keyring")
MAJOR_MINOR = ".".join(PYTHON_VERSION.split(".")[:2])

ROOT = Path(__file__).resolve().parent.parent
BASE_URL = f"https://github.com/astral-sh/python-build-standalone/releases/download/{PBS_RELEASE}"


@dataclass(frozen=True)
class Target:
    name: str
    triple: str  # python-build-standalone
    platforms: tuple[str, ...]  # pip --platform, newest first
    windows: bool = False
    # Platform-specific dependencies: markers are evaluated on the building machine, not on the
    # target, so what the target needs and this machine would skip is listed here.
    extra_requirements: tuple[str, ...] = ()

    @property
    def launcher(self) -> str:
        return "secret-env.exe" if self.windows else "secret-env"

    @property
    def python_dir(self) -> str:
        return "python"

    @property
    def site_packages(self) -> Path:
        base = Path("python")
        return (
            base / "Lib" / "site-packages"
            if self.windows
            else (base / "lib" / f"python{MAJOR_MINOR}" / "site-packages")
        )

    @property
    def native_extension(self) -> str:
        return "*.pyd" if self.windows else "*.so"


TARGETS = {
    target.name: target
    for target in (
        Target("windows-x64", "x86_64-pc-windows-msvc", ("win_amd64",), True, ("pywin32-ctypes",)),
        Target(
            "linux-x64",
            "x86_64-unknown-linux-gnu",
            ("manylinux_2_28_x86_64", "manylinux2014_x86_64"),
        ),
        Target(
            "linux-arm64",
            "aarch64-unknown-linux-gnu",
            ("manylinux_2_28_aarch64", "manylinux2014_aarch64"),
        ),
        Target("macos-x64", "x86_64-apple-darwin", ("macosx_10_13_x86_64",)),
        Target("macos-arm64", "aarch64-apple-darwin", ("macosx_11_0_arm64",)),
    )
}

# Not needed to run the library; removed to shrink the archives.
TRIMMED = {
    True: ("include", "libs", "tcl", "Lib/test", "Lib/idlelib", "Lib/turtledemo", "Lib/tkinter"),
    False: (
        "include",
        "share",
        f"lib/python{MAJOR_MINOR}/test",
        f"lib/python{MAJOR_MINOR}/idlelib",
        f"lib/python{MAJOR_MINOR}/turtledemo",
        f"lib/python{MAJOR_MINOR}/tkinter",
    ),
}

ENTRY_POINT = "import sys\nfrom ssh_secret_env.__main__ import main\nsys.exit(main())\n"
# "<launcher_dir>" is replaced by the folder of the .exe when it starts.
SHEBANG = b"#!<launcher_dir>\\python\\python.exe\r\n"

# Follows symbolic links, so `ln -s .../secret-env ~/.local/bin/secret-env` works.
POSIX_LAUNCHER = """\
#!/bin/sh
self=$0
while [ -h "$self" ]; do
  directory=$(cd "$(dirname "$self")" && pwd)
  link=$(readlink "$self")
  case $link in
    /*) self=$link ;;
    *) self=$directory/$link ;;
  esac
done
here=$(cd "$(dirname "$self")" && pwd)
exec "$here/python/bin/python3" -s -m ssh_secret_env "$@"
"""

README_WINDOWS = """secret-env {version} (Windows x64)

Nothing to install: unzip anywhere and run

    secret-env.exe --help

The folder is self-contained (embedded Python {python} and every dependency). Keep
secret-env.exe and the python\\ folder together; the folder can be moved or copied.

    secret-env.exe encrypt MDP %USERPROFILE%\\.ssh\\id_ed25519.pub
    secret-env.exe decrypt --shell powershell MDP_PLAIN %USERPROFILE%\\.ssh\\id_ed25519 <value>
"""

README_POSIX = """secret-env {version} ({name})

Nothing to install: unpack anywhere and run

    ./secret-env --help

The folder is self-contained (embedded Python {python} and every dependency). Keep
secret-env and the python/ folder together; the folder can be moved or copied. To use the command
from anywhere, link it into a directory of your PATH:

    ln -s "$PWD/secret-env" ~/.local/bin/secret-env

    eval "$(./secret-env encrypt MDP ~/.ssh/id_ed25519.pub)"
    eval "$(./secret-env decrypt MDP_PLAIN ~/.ssh/id_ed25519 "$MDP")"
{notes}"""

NOTES = {
    "macos": """
macOS: a file downloaded with a browser is quarantined and Gatekeeper may refuse the embedded
Python. Remove the quarantine once after unpacking:

    xattr -dr com.apple.quarantine .
""",
    "linux": "\nLinux: needs glibc 2.28 or newer (Debian 10, Ubuntu 18.10, RHEL 8 or later).\n",
}


def log(message: str) -> None:
    print(f"==> {message}", file=sys.stderr, flush=True)


def download(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as response:
        return response.read()


def fetch_python(target: Target, destination: Path) -> None:
    """Downloads the embedded Python of the target, checks its SHA256 and extracts it."""
    archive = f"cpython-{PYTHON_VERSION}+{PBS_RELEASE}-{target.triple}-install_only.tar.gz"
    log(f"[{target.name}] downloading {archive}")
    data = download(f"{BASE_URL}/{archive.replace('+', '%2B')}")
    sums = download(f"{BASE_URL}/SHA256SUMS").decode()
    expected = next((line.split()[0] for line in sums.splitlines() if line.endswith(archive)), "")
    if not expected:
        raise SystemExit(f"no checksum published for {archive}")
    if hashlib.sha256(data).hexdigest() != expected:
        raise SystemExit(f"checksum mismatch for {archive}")
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        tar.extractall(destination, filter="data")


def trim(target: Target, folder: Path) -> None:
    python = folder / "python"
    for name in TRIMMED[target.windows]:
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


def install_dependencies(target: Target, wheel: Path, folder: Path) -> None:
    log(f"[{target.name}] installing the dependencies")
    platforms = [option for name in target.platforms for option in ("--platform", name)]
    subprocess.run(
        [
            sys.executable, "-m", "pip", "install", "--quiet", "--no-compile",
            "--target", str(folder / target.site_packages),
            *platforms,
            "--python-version", MAJOR_MINOR,
            "--implementation", "cp",
            "--abi", f"cp{MAJOR_MINOR.replace('.', '')}",
            "--only-binary=:all:",
            f"{wheel}[{','.join(EXTRAS)}]", *target.extra_requirements,
        ],
        check=True,
    )  # fmt: skip
    # pip writes console scripts whose shebang is the building machine's Python: useless here.
    shutil.rmtree(folder / target.site_packages / "bin", ignore_errors=True)


def build_windows_launcher() -> bytes:
    """secret-env.exe: a pip/distlib console launcher followed by a shebang and a zipped script."""
    import pip._vendor.distlib as distlib

    launcher = (Path(distlib.__file__).parent / "t64.exe").read_bytes()
    script = io.BytesIO()
    with zipfile.ZipFile(script, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("__main__.py", ENTRY_POINT)
    return launcher + SHEBANG + script.getvalue()


def write_launcher(target: Target, folder: Path) -> None:
    path = folder / target.launcher
    if target.windows:
        path.write_bytes(build_windows_launcher())
        return
    path.write_text(POSIX_LAUNCHER, encoding="ascii", newline="\n")
    path.chmod(0o755)


def write_readme(target: Target, version: str, folder: Path) -> None:
    if target.windows:
        text, newline = README_WINDOWS.format(version=version, python=PYTHON_VERSION), "\r\n"
    else:
        notes = NOTES[target.name.partition("-")[0]]
        text = README_POSIX.format(
            version=version, name=target.name, python=PYTHON_VERSION, notes=notes
        )
        newline = "\n"
    (folder / "README.txt").write_text(text, encoding="utf-8", newline=newline)


def check(target: Target, folder: Path) -> None:
    site = folder / target.site_packages
    required = ["ssh_secret_env/__main__.py", "pyrage", "cryptography", "age", "keyring"]
    missing = [name for name in required if not (site / name).exists()]
    interpreter = "python.exe" if target.windows else "bin/python3"
    if not (folder / "python" / interpreter).exists():
        missing.append(interpreter)
    if missing:
        raise SystemExit(f"[{target.name}] incomplete archive, missing: {missing}")
    if not any(site.glob(f"pyrage/{target.native_extension}")):
        raise SystemExit(f"[{target.name}] pyrage has no binary for this platform")


def write_archive(target: Target, folder: Path, output: Path) -> Path:
    if target.windows:
        path = output / f"{folder.name}.zip"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
            for file in sorted(folder.rglob("*")):
                if file.is_file():
                    archive.write(file, Path(folder.name) / file.relative_to(folder))
    else:
        # tar keeps the executable bits and the symbolic links of the embedded Python.
        path = output / f"{folder.name}.tar.gz"
        with tarfile.open(path, "w:gz", compresslevel=9) as archive:
            archive.add(folder, arcname=folder.name)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    (output / f"{path.name}.sha256").write_text(f"{digest}  {path.name}\n", encoding="ascii")
    log(f"[{target.name}] {path} ({path.stat().st_size / 1_048_576:.1f} MiB)")
    return path


def package(target: Target, wheel: Path, version: str, work: Path, output: Path) -> Path:
    folder = work / f"ssh-secret-env-{version}-{target.name}"
    folder.mkdir()
    fetch_python(target, folder)
    trim(target, folder)
    install_dependencies(target, wheel, folder)
    write_launcher(target, folder)
    write_readme(target, version, folder)
    if (ROOT / "LICENSE").is_file():
        shutil.copy(ROOT / "LICENSE", folder / "LICENSE")
    check(target, folder)
    return write_archive(target, folder, output)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument(
        "--target",
        action="append",
        choices=[*TARGETS, "all"],
        help="repeatable (default: all)",
    )
    parser.add_argument("--output", type=Path, default=ROOT / "dist", help="default: dist/")
    arguments = parser.parse_args()
    names = arguments.target or ["all"]
    selected = list(TARGETS.values()) if "all" in names else [TARGETS[name] for name in names]
    arguments.output.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="secret-env-package-") as temporary:
        work = Path(temporary)
        wheel = build_wheel(work)
        version = wheel.name.split("-")[1]
        for target in selected:
            package(target, wheel, version, work, arguments.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
