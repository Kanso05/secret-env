#!/usr/bin/env bash
# Encrypts a secret with the public key, then decrypts it with the private key.
# Usage: ./bash.sh            (the secret is typed without echo)
# Key  : SECRET_ENV_KEY=~/.ssh/my_key ./bash.sh   (default: ~/.ssh/id_ed25519_secret_env)
set -euo pipefail

key="${SECRET_ENV_KEY:-$HOME/.ssh/id_ed25519_secret_env}"

read -r -s -p "Secret to encrypt: " secret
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
