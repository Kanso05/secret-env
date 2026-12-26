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
```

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

### Adding a line to a `.env` file

`secret-env dotenv` takes a location holding public keys: either a directory of `.pub` files (one key per file), or a single public key file. It lists the Ed25519 and RSA keys it finds with their fingerprint, asks which one to use (no question if there is only one), asks for the secret without echo, twice, and prints the `.env` line:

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

Ready-to-run scripts for Bash, ksh, PowerShell and Python, with instructions to generate a key pair on Windows, Linux, macOS and Unix, are in [`examples/`](examples/).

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

## Release

Pushing a version tag runs the tests, builds the wheel and the sdist, and creates a GitHub release with both attached:

```bash
# after bumping `version` in pyproject.toml
git tag v0.2.0 && git push origin v0.2.0
```

The tag must match the version in `pyproject.toml`. Once the release is created, the same packages are published to PyPI, so `pip install ssh-secret-env` gets the new version. A release can also be installed directly:

```bash
pip install https://github.com/Kanso05/secret-env/releases/download/v0.2.0/ssh_secret_env-0.2.0-py3-none-any.whl
```

PyPI publishing uses [trusted publishing](https://docs.pypi.org/trusted-publishers/), so no token is stored. One-time setup on pypi.org (*Your projects > Publishing*, or *Your account > Publishing* for a new project): add a GitHub publisher with owner `Kanso05`, repository `secret-env`, workflow `release.yml` and environment `pypi`. Then create an environment named `pypi` in the repository settings (*Settings > Environments*); adding yourself as a required reviewer makes each upload wait for your approval.

## License

MIT
