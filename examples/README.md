# Examples

Each script encrypts a secret typed without echo with the public key, then decrypts it with the private key.

| File | Environment |
|---|---|
| `bash.sh` | Bash (Linux, macOS, Git Bash) |
| `ksh.ksh` | Korn shell: ksh93, mksh, pdksh (Unix, BSD, AIX, Solaris) |
| `powershell.ps1` | PowerShell 7 (Windows, Linux, macOS) |
| `python_example.py` | Python, without going through the shell |

All of them read the key from `~/.ssh/id_ed25519_secret_env` (and `.pub` for the public key). `SECRET_ENV_KEY` points to another key:

```bash
SECRET_ENV_KEY=~/.ssh/my_key ./bash.sh
```

## Prerequisites

```bash
pip install ssh-secret-env
```

`secret-env` must be in the `PATH` for the shell scripts.

## Generating the key pair

The private key is never shared. The passphrase is optional but recommended: at the `Enter passphrase` prompt, type one, or leave it empty for an unprotected key.

Prefer Ed25519 to RSA (see the [README](../README.md#format-and-engines)).

### Linux

OpenSSH is almost always installed. If not: `sudo apt install openssh-client` (Debian, Ubuntu) or `sudo dnf install openssh-clients` (Fedora).

```bash
mkdir -p ~/.ssh && chmod 700 ~/.ssh
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_secret_env -C "secret-env"
```

`ssh-keygen` creates `id_ed25519_secret_env` (private, mode `600`) and `id_ed25519_secret_env.pub` (public).

### macOS

OpenSSH ships with the system. The command is the same as on Linux:

```bash
mkdir -p ~/.ssh && chmod 700 ~/.ssh
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_secret_env -C "secret-env"
```

To avoid retyping the passphrase, add the key to the macOS keychain:

```bash
ssh-add --apple-use-keychain ~/.ssh/id_ed25519_secret_env
```

This helps `ssh`. `secret-env` always reads the file and asks for the passphrase if the key has one.

### Windows

The OpenSSH client is included in Windows 10 and 11. If it is missing: *Settings > Apps > Optional features > OpenSSH Client*. In PowerShell:

```powershell
New-Item -ItemType Directory -Force "$HOME/.ssh" | Out-Null
ssh-keygen -t ed25519 -f "$HOME/.ssh/id_ed25519_secret_env" -C "secret-env"
```

The keys are created in `C:\Users\<name>\.ssh\`. For a key without a passphrase, just press Enter at the prompt; avoid `-N ""`, whose quote handling varies between PowerShell versions.

With Git Bash, the Linux command works as is; then add `--shell posix` to `secret-env`.

### Unix (BSD, AIX, Solaris)

```sh
mkdir -p ~/.ssh && chmod 700 ~/.ssh
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_secret_env -C "secret-env"
```

Ed25519 needs OpenSSH 6.5 or newer. On an older system, use RSA:

```sh
ssh-keygen -t rsa -b 4096 -f ~/.ssh/id_ed25519_secret_env -C "secret-env"
```

The file keeps this name so that the scripts work unchanged, or pass the key you chose with `SECRET_ENV_KEY`.

On Alpine or a BSD, `pyrage` has no prebuilt binary: `pip` compiles it and needs Rust.

## Running an example

```bash
./bash.sh                       # Linux, macOS
./ksh.ksh                       # Unix
```

```powershell
./powershell.ps1                # Windows, Linux, macOS
```

```bash
python python_example.py
```

## Notes

- The scripts pass the secret through standard input (or the pipeline), not as an argument: an argument stays visible in the history and in `ps`.
- If the private key is protected, the passphrase is asked for on the terminal at decryption time. Without a terminal (cron, CI), see `--passphrase-file` in the [README](../README.md#from-the-shell).
- `bash.sh`, `ksh.ksh` and `python_example.py` were run with an Ed25519 key on Linux. `powershell.ps1` and the commands for Windows, macOS and Unix have not been tested. `ksh.ksh` was not run in a real ksh either: it was only run with `sh` (dash), since it uses POSIX syntax only.
