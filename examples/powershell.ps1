# Encrypts a secret with the public key, then decrypts it with the private key.
# Requires PowerShell 7 (pwsh), on Windows, Linux or macOS.
# Usage: ./powershell.ps1     (the secret is typed without echo)
# Key  : $env:SECRET_ENV_KEY = '~/.ssh/my_key' ; ./powershell.ps1
#        (default: ~/.ssh/id_ed25519_secret_env)
$ErrorActionPreference = 'Stop'

$key = if ($env:SECRET_ENV_KEY) { $env:SECRET_ENV_KEY } else { Join-Path $HOME '.ssh/id_ed25519_secret_env' }

$typed = Read-Host 'Secret to encrypt' -AsSecureString
$secret = [System.Net.NetworkCredential]::new('', $typed).Password

# The text goes through the pipeline: it stays out of the history and out of the process list.
# If secret-env fails, it prints "throw": Invoke-Expression then fails and the script stops.
$secret | secret-env encrypt --shell powershell MDP "$key.pub" | Invoke-Expression
Remove-Variable secret
Write-Host "Encrypted value: $env:MDP"

# The private key passphrase is asked for on the terminal if the key is protected.
secret-env decrypt --shell powershell MDP_PLAIN $key $env:MDP | Invoke-Expression
Write-Host "Decrypted value: $env:MDP_PLAIN"

# A decrypted variable is passed to every process launched afterwards.
Remove-Item Env:MDP_PLAIN, Env:MDP
