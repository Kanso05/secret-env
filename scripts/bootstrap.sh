#!/usr/bin/env bash
# Bootstrap: embedded Python -> venv -> dependencies -> automated tests.
#
# Usage: scripts/bootstrap.sh [--force] [-- <pytest arguments>]
#   --force  reinstall the embedded Python even if it is already up to date.
#
# Environment overrides: PYTHON_VERSION, PBS_RELEASE (python-build-standalone tag).
set -euo pipefail

PYTHON_VERSION="${PYTHON_VERSION:-3.13.18}"
PBS_RELEASE="${PBS_RELEASE:-20261215}"

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python_dir="$root/.python"
venv_dir="$root/.venv"
stamp="$PYTHON_VERSION+$PBS_RELEASE"

force=0
if [[ "${1:-}" == "--force" ]]; then force=1; shift; fi
[[ "${1:-}" == "--" ]] && shift

log() { printf '==> %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

command -v curl >/dev/null || die "curl is required"
command -v tar >/dev/null || die "tar is required"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) triple="x86_64-unknown-linux-gnu" ;;
  Linux-aarch64 | Linux-arm64) triple="aarch64-unknown-linux-gnu" ;;
  Darwin-x86_64) triple="x86_64-apple-darwin" ;;
  Darwin-arm64) triple="aarch64-apple-darwin" ;;
  *) die "unsupported platform: $(uname -s) $(uname -m)" ;;
esac

sha256() {
  if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# 1. Embedded Python (installed, or replaced when outdated or --force).
if [[ $force -eq 0 && -x "$python_dir/bin/python3" && "$(cat "$python_dir/.stamp" 2>/dev/null)" == "$stamp" ]]; then
  log "embedded Python $PYTHON_VERSION already installed"
else
  archive="cpython-$PYTHON_VERSION+$PBS_RELEASE-$triple-install_only.tar.gz"
  base="https://github.com/astral-sh/python-build-standalone/releases/download/$PBS_RELEASE"
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT

  log "downloading $archive"
  curl -fsSL --retry 3 -o "$work/$archive" "$base/${archive//+/%2B}"
  curl -fsSL --retry 3 -o "$work/SHA256SUMS" "$base/SHA256SUMS"

  expected="$(awk -v f="$archive" '$2 == f { print $1 }' "$work/SHA256SUMS")"
  [[ -n "$expected" ]] || die "no checksum published for $archive"
  [[ "$(sha256 "$work/$archive")" == "$expected" ]] || die "checksum mismatch for $archive"

  log "installing embedded Python into $python_dir"
  tar -xzf "$work/$archive" -C "$work"
  rm -rf "$python_dir"
  mv "$work/python" "$python_dir"
  printf '%s' "$stamp" >"$python_dir/.stamp"
  # The venv was built on the previous interpreter: rebuild it.
  rm -rf "$venv_dir"
fi

# 2. Virtual environment bound to the embedded Python.
log "creating the virtual environment"
"$python_dir/bin/python3" -m venv --clear "$venv_dir"

# 3. Dependencies.
log "installing the dependencies"
"$venv_dir/bin/python" -m pip install --quiet --upgrade pip
(cd "$root" && "$venv_dir/bin/python" -m pip install --quiet -e ".[dev]")

# 4. Automated tests.
log "running the tests"
cd "$root"
exec "$venv_dir/bin/python" -m pytest "$@"
