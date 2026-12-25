# ssh-secret-env

Chiffre et déchiffre des secrets avec une paire de clés SSH, depuis Python ou depuis le shell, où le résultat alimente une variable d'environnement. Clés Ed25519 et RSA, avec ou sans passphrase.

## Installation

```bash
pip install ssh-secret-env
```

Le chiffrement repose sur `pyrage`, qui fournit des binaires pour Linux glibc (x86-64 et ARM64), macOS et Windows. Ailleurs, comme sur Alpine, pip le compile et demande Rust.

## Depuis Python

```python
import os
from getpass import getpass

from ssh_secret_env import chiffrer, dechiffrer

os.environ["MDP"] = chiffrer("mon secret", "~/.ssh/id_ed25519.pub")

mdp = dechiffrer(os.environ["MDP"], "~/.ssh/id_ed25519", passphrase=getpass())
```

- `passphrase` est inutile si la clé privée n'est pas protégée. Si elle manque, `dechiffrer` lève `PassphraseRequise`.
- Tout autre refus lève `ErreurSecret`, dont `PassphraseRequise` hérite. Un fichier de clé illisible lève `OSError`.
- `moteur="pyage"` choisit l'autre moteur, décrit plus bas.

## Depuis le shell

Un processus ne peut pas modifier l'environnement du shell qui l'a lancé. `secret-env` écrit donc l'instruction à exécuter, et le shell l'évalue.

```bash
# Chiffrer : texte en argument, sur l'entrée standard, ou saisi sans écho
eval "$(secret-env chiffrer MDP ~/.ssh/id_ed25519.pub 'mon secret')"
eval "$(secret-env chiffrer MDP ~/.ssh/id_ed25519.pub < secret.txt)"
eval "$(secret-env chiffrer MDP ~/.ssh/id_ed25519.pub)"

# Déchiffrer : la passphrase est demandée si la clé est protégée
eval "$(secret-env dechiffrer MDP_CLAIR ~/.ssh/id_ed25519 "$MDP")"

# Sans terminal (cron, CI) ; les options se placent juste après l'action
eval "$(secret-env dechiffrer --passphrase-fichier /run/secrets/pp MDP_CLAIR ~/.ssh/id_ed25519 "$MDP")"
```

PowerShell 7 :

```powershell
secret-env chiffrer --shell powershell MDP ~/.ssh/id_ed25519.pub 'mon secret' | Invoke-Expression
secret-env dechiffrer --shell powershell MDP_CLAIR ~/.ssh/id_ed25519 $env:MDP | Invoke-Expression
```

- **En cas d'échec**, l'instruction produite échoue aussi : `set -e` et `||` fonctionnent, et la variable garde son ancienne valeur.
- **Un texte en argument** reste visible dans l'historique et dans `ps`. L'entrée standard l'évite.
- **Un texte qui commence par un tiret** doit être précédé de `--`.
- **Sur l'entrée standard**, un seul saut de ligne final est retiré.
- **Une variable déchiffrée** est transmise à tous les processus lancés ensuite : `unset` après usage.
- **Windows** n'a pas été testé. `powershell` y est la valeur par défaut de `--shell` ; Git Bash demande `--shell posix`.

## Format et moteurs

Par défaut, une valeur est un fichier au format standard [age](https://age-encryption.org), encodé en base64 sur une ligne. Elle se déchiffre donc aussi sans ce paquet :

```bash
echo "$MDP" | base64 -d | age -d -i ~/.ssh/id_ed25519
```

Préfère une clé Ed25519 à une clé RSA : `pyrage` 1.4.0 embarque une version de la librairie Rust `rsa` sensible à une [attaque par mesure de temps](https://rustsec.org/advisories/RUSTSEC-2023-0071.html), surtout dans un service exposé au réseau.

Un second moteur, `pyage`, s'installe avec `pip install 'ssh-secret-env[pyage]'` et se choisit avec `--moteur pyage`. Il s'adresse à ceux qui ont déjà des valeurs chiffrées avec lui.

| | `pyrage` (défaut) | `pyage` |
|---|---|---|
| Implémentation | Rust | Python |
| Maintenance | active | aucune version depuis mai 2023 |
| Avis de l'auteur | | non conçu pour être sûr |
| Lisible par l'outil `age` | oui | RSA 2048 et 4096 seulement |

Les valeurs ne s'échangent pas de façon fiable entre les deux moteurs, et jamais avec une clé Ed25519. De plus, `pyage` utilise les types DSA que `cryptography` a dépréciés : si une version les retire, il faudra revenir à la précédente pour relire ses valeurs.

## Développement

```bash
pip install -e '.[dev]'
pytest --cov
python -m build
```

Le code suit l'architecture hexagonale, et un test vérifie que le cœur n'importe ni adaptateur ni paquet tiers.

```
src/ssh_secret_env/
├── api.py                   chiffrer, dechiffrer
├── __main__.py              commande secret-env
├── composition.py           choix du moteur
├── domaine/modele.py        règles : nom et contenu admissibles
├── application/
│   ├── ports.py             Moteur, SourcePassphrase, Environnement
│   └── services.py          cas d'usage
└── adaptateurs/
    ├── entrants/cli.py      arguments, entrée standard
    └── sortants/            moteurs, passphrase, export vers le shell
```

## Licence

MIT
