#!/usr/bin/env ksh
# Encrypts a secret with the public key, then decrypts it with the private key.
# POSIX syntax: works with ksh93, mksh and pdksh.
# Usage: ./ksh.ksh            (the secret is typed without echo)
# Key  : SECRET_ENV_KEY=~/.ssh/my_key ./ksh.ksh   (default: ~/.ssh/id_ed25519_secret_env)
set -eu

key="${SECRET_ENV_KEY:-$HOME/.ssh/id_ed25519_secret_env}"

printf 'Secret to encrypt: '
stty -echo
read -r secret
stty echo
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
