# ssh-secret-env

Encrypts and decrypts secrets with an SSH key pair, from Python or from the shell, where the result feeds an environment variable. Ed25519 and RSA keys, with or without a passphrase.

## Installation

```bash
pip install ssh-secret-env
```

Encryption relies on `pyrage`, which ships binaries for Linux glibc (x86-64 and ARM64), macOS and Windows. Elsewhere, such as on Alpine, pip compiles it and needs Rust.

## From Python

```python
import os
from getpass import getpass

from ssh_secret_env import decrypt, encrypt

os.environ["MDP"] = encrypt("my secret", "~/.ssh/id_ed25519.pub")

password = decrypt(os.environ["MDP"], "~/.ssh/id_ed25519", passphrase=getpass())
```

- `passphrase` is unnecessary if the private key is not protected. If it is missing, `decrypt` raises `PassphraseRequired`.
- Any other refusal raises `SecretError`, from which `PassphraseRequired` inherits. An unreadable key file raises `OSError`.
- `engine="pyage"` selects the other engine, described below.

## From the shell

A process cannot change the environment of the shell that launched it. So `secret-env` writes the instruction to run, and the shell evaluates it.

```bash
# Encrypt: text as an argument, on standard input, or typed without echo
eval "$(secret-env encrypt MDP ~/.ssh/id_ed25519.pub 'my secret')"
eval "$(secret-env encrypt MDP ~/.ssh/id_ed25519.pub < secret.txt)"
eval "$(secret-env encrypt MDP ~/.ssh/id_ed25519.pub)"

# Decrypt: the passphrase is asked for if the key is protected
eval "$(secret-env decrypt MDP_PLAIN ~/.ssh/id_ed25519 "$MDP")"

# Without a terminal (cron, CI); options go right after the action
eval "$(secret-env decrypt --passphrase-file /run/secrets/pp MDP_PLAIN ~/.ssh/id_ed25519 "$MDP")"

# Passphrase kept in the system keystore (pip install 'ssh-secret-env[keyring]')
keyring set secret-env id_ed25519        # once: stores the passphrase
eval "$(secret-env decrypt --keyring MDP_PLAIN ~/.ssh/id_ed25519 "$MDP")"
```

With `--keyring`, the passphrase is read from the system keystore (Windows Credential Manager, macOS Keychain, Secret Service or KWallet on Linux) under the service `secret-env`. The entry is named after the private key file; `--keyring-entry NAME` picks another one. It cannot be combined with `--passphrase-file`. If the entry is missing, the command fails and tells how to store it; it never falls back to a prompt.

PowerShell 7:

```powershell
secret-env encrypt --shell powershell MDP ~/.ssh/id_ed25519.pub 'my secret' | Invoke-Expression
secret-env decrypt --shell powershell MDP_PLAIN ~/.ssh/id_ed25519 $env:MDP | Invoke-Expression
```

- **On failure**, the instruction produced fails too: `set -e` and `||` work, and the variable keeps its old value.
- **A text given as an argument** stays visible in the history and in `ps`. Standard input avoids that.
- **A text that starts with a dash** must be preceded by `--`.
- **On standard input**, a single trailing newline is removed.
- **A decrypted variable** is passed to every process launched afterwards: `unset` it after use.
- **Windows** has not been tested. `powershell` is the default value of `--shell` there; Git Bash needs `--shell posix`.

### Typing the text to encrypt

`encrypt` gets the text to encrypt in one of three ways, in this order:

| How | Command | Good for |
|---|---|---|
| Typed, hidden | `eval "$(secret-env encrypt MDP ~/.ssh/id_ed25519.pub)"` | a secret you type yourself |
| Standard input | `printf '%s\n' "$secret" \| secret-env encrypt MDP ~/.ssh/id_ed25519.pub` | scripts, files, password managers |
| Argument | `secret-env encrypt MDP ~/.ssh/id_ed25519.pub 'my secret'` | quick tests only |

To type the secret, give no text and run the command from a terminal. A `Text (hidden input):` prompt appears, and nothing you type is echoed or stored in the shell history. Press Enter to validate. Unlike `dotenv`, it does not ask for a confirmation, so retype carefully, or check the result with `decrypt`.

```console
$ eval "$(secret-env encrypt MDP ~/.ssh/id_ed25519.pub)"
Text (hidden input):
$ echo "$MDP"
YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IHNzaC1lZDI1NTE5IEwyT05EdyBJ...
```

The prompt appears even inside `$(...)`, because it is read from the terminal and not from standard input. Without a terminal (cron, CI), use standard input.

The text must be non-empty UTF-8 without a null byte. It can span several lines, and a single trailing newline is removed. The variable then holds the encrypted value in base64 on a single line.

To append the result to a `.env` file instead of setting a variable, use `dotenv`, below.

### Adding a line to a `.env` file

`secret-env dotenv` takes a location holding public keys: either a directory of `.pub` files (one key per file), or a single public key file. On a terminal, it lists the Ed25519 and RSA keys it finds with their fingerprint, asks which one to use (no question if there is only one), asks for the variable name, asks for the secret without echo, twice, and prints the `.env` line:

```console
$ secret-env dotenv ~/.ssh >> .env
1) id_ed25519.pub  ssh-ed25519  SHA256:L2ONDxf+rGMVHTkR1moI6LqdwCTBeqWqxvk+EXDSPIU  me@host
2) id_rsa.pub  ssh-rsa  SHA256:TbUNx/Mxe/PBKpLX+xiEZVszbvHu9Ee6JyxfFm6xsVM  me@host
Public key [1-2]: 1
Variable name: MDP
Secret to encrypt (hidden input):
Confirm the secret:
```

The line appended to `.env` is `MDP=<value>`, where the value is the encrypted secret in base64 on a single line, with no quote needed. The menu and the questions go to standard error, so only the line reaches `>> .env`; on an error, nothing is written. `--name MDP` skips the variable name question and `--engine` selects the engine. To read the value back, use `secret-env decrypt` or `decrypt()` with the private key.

`--key` picks the public key without the menu: its number in the list, its file name or its fingerprint. `--name` and `--key` also skip the matching questions on a terminal.

#### From a script

Without a terminal, nothing can be asked, so the secret is read from standard input, like `encrypt` does (a single trailing newline is removed, no confirmation). `--name` is then required, and so is `--key` if the location holds several keys:

```bash
printf '%s\n' "$secret" | secret-env dotenv ~/.ssh --key id_ed25519.pub --name MDP >> .env
secret-env dotenv ~/.ssh/id_ed25519.pub --name MDP < secret.txt >> .env
```

```powershell
$secret | secret-env dotenv ~/.ssh --key id_ed25519.pub --name MDP | Add-Content .env
```

On an error nothing is written to standard output, so `>> .env` is left untouched. In PowerShell 5.1, `>>` writes UTF-16 and a piped text is not UTF-8: use PowerShell 7 and `Add-Content`.

### One value per server

To keep secrets in a git repository, encrypt them with the **public** keys, and let each server decrypt with its own **private** key. When servers need different values (a database password for production, another for staging), the variable holds a table with one value per key:

```
DB=TJt59PtgtJOBgOIXm26MJmt6OQQ:YWdlLWVuY3J5…,/YyLWtBmd1Y7Tw4vhFG+78ZVjeg:YWdlLWVuY3J5…
```

Each entry is `ID:VALUE`, separated by commas. `VALUE` is the usual base64 value. `ID` identifies the key pair: the SHA-1 of the public key, in base64 without padding, which is what `ssh-keygen -E sha1 -lf id_ed25519.pub` prints after `SHA1:`. The line needs no quote in a `.env`, in a Docker `--env-file` or in a shell.

**Adding a server.** Run `dotenv --update` once per server, with that server's public key and its own secret. It adds the entry to the variable of the `.env` file, or replaces it if that key already has one, and leaves the other entries and lines untouched:

```bash
secret-env dotenv keys/ --key prod.pub    --name DB --update .env      # asks for the prod secret
secret-env dotenv keys/ --key staging.pub --name DB --update .env      # then the staging one
printf '%s\n' "$secret" | secret-env dotenv keys/ --key prod.pub --name DB --update .env  # in a script
```

The other servers' values cannot be rebuilt without their secrets, which is why the table is edited in place rather than regenerated. If `DB` already holds a single value (not a table), `--update` refuses to replace it unless you add `--force`. The file is written atomically, keeps its permissions (a new file is created with mode `600`), and nothing is written to standard output.

**On the server**, nothing changes: `decrypt` reads the identifier from the private key and picks the matching value, without asking for the passphrase to do so (an OpenSSH private key stores its public part in clear):

```bash
eval "$(secret-env decrypt DB_PASSWORD ~/.ssh/id_ed25519 "$DB")"
```

```python
password = decrypt(os.environ["DB"], "~/.ssh/id_ed25519", passphrase=...)
```

If the table has no value for the key, the error gives the key's identifier and the identifiers the table holds, to find which server is missing. A key in the old PEM format (`BEGIN RSA PRIVATE KEY`) shows no public part, so every value is tried in turn, and the passphrase is asked for once.

A plain value without a table keeps working exactly as before. Each value is a standard age file, so one entry can also be decrypted by hand: `echo "$VALUE" | base64 -d | age -d -i ~/.ssh/id_ed25519`.

### Encrypting a file

`secret-env encrypt-file` encrypts any file with a public key and writes the result, base64-encoded on a single line, to a `.b64` file:

```bash
secret-env encrypt-file report.pdf ~/.ssh/id_ed25519.pub     # writes report.pdf.b64
secret-env encrypt-file report.pdf ~/.ssh/id_ed25519.pub -o backup/report.b64
```

- **Any content** is accepted: binary, empty, or text in any encoding. The file is read whole into memory, and base64 makes the output about a third bigger than the encrypted file.
- **The original file is never modified.** The output is not overwritten unless you pass `--force`, and it can never be the source file itself.
- **Nothing is written to standard output** (only `secret-env: wrote report.pdf.b64` on standard error), and an error (unreadable file, wrong key) leaves no `.b64` file behind, because the encryption is done before the output is created.
- **`--engine`** selects the engine, as everywhere else.

The format is the same as for the variables: a standard [age](https://age-encryption.org) file, base64-encoded. It is decrypted with the private key, with or without this package:

```bash
base64 -d report.pdf.b64 | age -d -i ~/.ssh/id_ed25519 > report.pdf
```

Ready-to-run scripts for Bash, ksh, zsh, PowerShell and Python, with instructions to generate a key pair on Windows, Linux, macOS and Unix, are in [`examples/`](examples/).

## Format and engines

By default, a value is a file in the standard [age](https://age-encryption.org) format, base64-encoded on one line. It can therefore also be decrypted without this package:

```bash
echo "$MDP" | base64 -d | age -d -i ~/.ssh/id_ed25519
```

Prefer an Ed25519 key to an RSA key: `pyrage` 1.4.0 embeds a version of the Rust `rsa` library that is vulnerable to a [timing attack](https://rustsec.org/advisories/RUSTSEC-2023-0071.html), especially in a service exposed to the network.

A second engine, `pyage`, is installed with `pip install 'ssh-secret-env[pyage]'` and selected with `--engine pyage`. It is meant for those who already have values encrypted with it.

| | `pyrage` (default) | `pyage` |
|---|---|---|
| Implementation | Rust | Python |
| Maintenance | active | no release since May 2023 |
| Author's opinion | | not designed to be secure |
| Readable by the `age` tool | yes | RSA 2048 and 4096 only |

Values cannot be reliably exchanged between the two engines, and never with an Ed25519 key. Moreover, `pyage` uses the DSA types that `cryptography` has deprecated: if a version removes them, you will have to go back to the previous one to read your values.

## Development

```bash
pip install -e '.[dev]'
pytest --cov
python -m build
```

The code follows the hexagonal architecture, and a test checks that the core imports neither an adapter nor a third-party package.

```
src/ssh_secret_env/
├── api.py                   encrypt, decrypt
├── __main__.py              secret-env command
├── composition.py           engine selection
├── domain/model.py          rules: admissible name and content
├── application/
│   ├── ports.py             Engine, PassphraseSource, Environment
│   └── services.py          use cases
└── adapters/
    ├── inbound/cli.py       arguments, standard input
    └── outbound/            engines, passphrase, export to the shell
```

## Standalone archives (Windows, Linux, macOS)

To use `secret-env` as an application, without Python or `pip` on the machine:

```bash
scripts/bootstrap.sh                                   # or scripts/bootstrap.ps1: creates .venv
.venv/bin/python scripts/package.py                    # every target, into dist/
.venv/bin/python scripts/package.py --target linux-x64 # or windows-x64, linux-arm64, macos-x64, macos-arm64
```

| Archive | Launcher |
|---|---|
| `ssh-secret-env-<version>-windows-x64.zip` | `secret-env.exe` |
| `ssh-secret-env-<version>-linux-x64.tar.gz`, `-linux-arm64` | `secret-env` (needs glibc 2.28 or newer) |
| `ssh-secret-env-<version>-macos-x64.tar.gz`, `-macos-arm64` | `secret-env` (run `xattr -dr com.apple.quarantine .` once after downloading with a browser) |

Each archive has a `.sha256` file. The script runs on any of the three systems: it downloads the embedded Python of the target (checksum verified) and the wheels of every dependency for that platform (`pyage` and `keyring` included), without running anything from the target. Unpack the archive anywhere and run `secret-env --help`: the folder holds the launcher and a `python/` directory with the library and its dependencies, and can be moved or copied. On Linux and macOS the launcher follows symbolic links: `ln -s "$PWD/secret-env" ~/.local/bin/secret-env` puts it on the `PATH`.

A virtual environment is not used inside the archives: it records the absolute path of its Python and breaks as soon as it is moved. The embedded Python's own `site-packages` isolates the dependencies the same way and stays relocatable.

## Release

Pushing a version tag runs the tests, builds the wheel, the sdist and the standalone archives, runs the Windows, Linux x64 and macOS arm64 ones on a real runner (unpacked in a folder whose name contains a space, then an encrypt/decrypt round trip; the Linux arm64 and macOS Intel ones are built but not run), and creates a GitHub release with all of them attached. Only the wheel and the sdist go to PyPI:

```bash
# after bumping `version` in pyproject.toml
git tag v0.2.9 && git push origin v0.2.9
```

The tag must match the version in `pyproject.toml`. A tag that is not of the form `vX.Y.Z` (for example `v0.3.0rc1`, version `0.3.0rc1`) creates a GitHub pre-release and is never sent to PyPI: use it to test the release. Otherwise, once the release is created, the same packages are published to PyPI, so `pip install ssh-secret-env` gets the new version. A release can also be installed directly:

```bash
pip install https://github.com/Kanso05/secret-env/releases/download/v0.2.9/ssh_secret_env-0.2.9-py3-none-any.whl
```

PyPI publishing uses [trusted publishing](https://docs.pypi.org/trusted-publishers/), so no token is stored. One-time setup on pypi.org (*Your projects > Publishing*, or *Your account > Publishing* for a new project): add a GitHub publisher with owner `Kanso05`, repository `secret-env`, workflow `release.yml` and environment `pypi`. Then create an environment named `pypi` in the repository settings (*Settings > Environments*); adding yourself as a required reviewer makes each upload wait for your approval.

## License

MIT
