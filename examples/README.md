# Examples

Each script encrypts a secret typed without echo with the public key, then decrypts it with the private key.

| File | Environment |
|---|---|
| `bash.sh` | Bash (Linux, macOS, Git Bash) |
| `ksh.ksh` | Korn shell: ksh93, mksh, pdksh (Unix, BSD, AIX, Solaris) |
| `zsh.zsh` | Zsh (Linux, macOS) |
| `powershell.ps1` | PowerShell 7 (Windows, Linux, macOS) |
| `python_example.py` | Python, without going through the shell |
| [`keystores.md`](keystores.md) | Reading the key passphrase from Azure Key Vault, Azure DevOps, AWS, Delinea, a Java keystore or Terraform |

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
./zsh.zsh                       # Linux, macOS
```

```powershell
./powershell.ps1                # Windows, Linux, macOS
```

```bash
python python_example.py
```

## Typing the secret to encrypt

The scripts ask for the secret with a hidden prompt. To do the same by hand, give `secret-env encrypt` no text:

```bash
eval "$(secret-env encrypt MDP ~/.ssh/id_ed25519_secret_env.pub)"   # Text (hidden input):
```

To write the encrypted value straight into a `.env` file, let `secret-env dotenv` list the keys of a directory and ask for the name and the secret:

```bash
secret-env dotenv ~/.ssh >> .env
```

In a script, give the secret on standard input and the choices as options:

```bash
printf '%s\n' "$secret" | secret-env dotenv ~/.ssh --key id_ed25519_secret_env.pub --name MDP >> .env
```

See the [README](../README.md#typing-the-text-to-encrypt) for the other ways to give the text.

## One value per server

When each server has its own key and its own secret, add one entry per server to the same variable:

```bash
secret-env dotenv ~/keys --key prod.pub --name DB --update .env
secret-env dotenv ~/keys --key staging.pub --name DB --update .env
```

Each server then runs the same `secret-env decrypt` with its own private key and gets its own value. See the [README](../README.md#one-value-per-server).

## Encrypting a file

```bash
secret-env encrypt-file notes.txt ~/.ssh/id_ed25519_secret_env.pub        # writes notes.txt.b64
base64 -d notes.txt.b64 | age -d -i ~/.ssh/id_ed25519_secret_env > notes.txt
```

See the [README](../README.md#encrypting-a-file) for the options.

## Notes

- The scripts pass the secret through standard input (or the pipeline), not as an argument: an argument stays visible in the history and in `ps`.
- If the private key is protected, the passphrase is asked for on the terminal at decryption time. Without a terminal (cron, CI), see `--passphrase-file` in the [README](../README.md#from-the-shell).
- `bash.sh`, `ksh.ksh`, `zsh.zsh`, `python_example.py` and `powershell.ps1` (PowerShell 7.7.1) were run with an Ed25519 key on Linux. Windows, macOS and Unix, including the key generation commands for them, have not been tested. `ksh.ksh` and `zsh.zsh` were run in a real ksh and a real zsh.
