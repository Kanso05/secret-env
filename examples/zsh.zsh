#!/usr/bin/env zsh
# Encrypts a secret with the public key, then decrypts it with the private key.
# Usage: ./zsh.zsh            (the secret is typed without echo)
# Key  : SECRET_ENV_KEY=~/.ssh/my_key ./zsh.zsh   (default: ~/.ssh/id_ed25519_secret_env)
set -eu

key="${SECRET_ENV_KEY:-$HOME/.ssh/id_ed25519_secret_env}"

read -r -s "secret?Secret to encrypt: "
echo

# The text goes through standard input: it stays out of the history and out of ps.
# If secret-env fails, it prints "false": eval then fails and set -e stops the script.
eval "$(printf '%s\n' "$secret" | secret-env encrypt MDP "$key.pub")"
unset secret
echo "Encrypted value: $MDP"

# The private key passphrase is asked for on the terminal if the key is protected.
eval "$(secret-env decrypt MDP_PLAIN "$key" "$MDP")"
echo "Decrypted value: $MDP_PLAIN"

# A decrypted variable is passed to every process launched afterwards.
unset MDP_PLAIN MDP
