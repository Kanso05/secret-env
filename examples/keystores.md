# Using a secret store for the key passphrase

`secret-env decrypt` needs the passphrase of the private key when the key is protected. On a server or in a pipeline there is no terminal, so the passphrase comes from a secret store and goes to `--passphrase-file`.

The pattern is always the same: the store command prints the passphrase, and the shell hands it to `secret-env` through a file descriptor, so it never touches the disk, the command line or `ps`.

```bash
eval "$(secret-env decrypt --passphrase-file <(PRINT_THE_PASSPHRASE) MDP_PLAIN ~/.ssh/id_ed25519 "$MDP")"
```

`<(...)` exists in bash, zsh and ksh93. Elsewhere (PowerShell, `sh`), use a temporary file readable only by you, deleted right after (see [PowerShell](#powershell)).

> The `--passphrase-file` pattern was run with a stand-in command for the store. The provider commands below were **not** run against the real services: check the flags against your CLI version.

For the local keystore of a workstation (Windows Credential Manager, macOS Keychain, Secret Service, KWallet), use `--keyring` instead, see the [README](../README.md#from-the-shell).

## Azure Key Vault

Store the passphrase once:

```bash
az keyvault secret set --vault-name my-vault --name secret-env-passphrase --value 'the passphrase'
```

Read it at decryption time (the identity running the command needs the `get` permission on secrets):

```bash
az login                                  # or a managed identity: az login --identity
eval "$(secret-env decrypt \
  --passphrase-file <(az keyvault secret show --vault-name my-vault \
      --name secret-env-passphrase --query value -o tsv) \
  MDP_PLAIN ~/.ssh/id_ed25519 "$MDP")"
```

## Azure DevOps

A secret variable (or a variable group linked to Key Vault) is **not** passed to scripts automatically: map it explicitly into the environment of the step. The private key can be a *secure file*.

```yaml
steps:
  - task: DownloadSecureFile@1
    name: sshKey
    inputs:
      secureFile: id_ed25519

  - bash: |
      pip install ssh-secret-env
      chmod 600 "$(sshKey.secureFilePath)"
      eval "$(secret-env decrypt --passphrase-file <(printf '%s' "$KEY_PASSPHRASE") \
        DB_PASSWORD "$(sshKey.secureFilePath)" "$ENCRYPTED_DB_PASSWORD")"
      ./deploy.sh                       # DB_PASSWORD is in the environment of this step only
    displayName: Decrypt and deploy
    env:
      KEY_PASSPHRASE: $(keyPassphrase)              # secret variable or Key Vault-backed group
      ENCRYPTED_DB_PASSWORD: $(encryptedDbPassword) # the encrypted value is not a secret by itself
```

To read the passphrase straight from Key Vault instead, use the `AzureKeyVault@2` task before the step (it exposes the secrets as variables) and keep the same mapping.

`KEY_PASSPHRASE` is visible to the processes of the step. Do not print it, and keep `set -x` off.

## Amazon (AWS)

Secrets Manager:

```bash
aws secretsmanager create-secret --name secret-env/passphrase --secret-string 'the passphrase'

eval "$(secret-env decrypt \
  --passphrase-file <(aws secretsmanager get-secret-value --secret-id secret-env/passphrase \
      --query SecretString --output text) \
  MDP_PLAIN ~/.ssh/id_ed25519 "$MDP")"
```

Systems Manager Parameter Store (`SecureString`):

```bash
aws ssm put-parameter --name /secret-env/passphrase --type SecureString --value 'the passphrase'

eval "$(secret-env decrypt \
  --passphrase-file <(aws ssm get-parameter --name /secret-env/passphrase --with-decryption \
      --query Parameter.Value --output text) \
  MDP_PLAIN ~/.ssh/id_ed25519 "$MDP")"
```

On EC2, ECS or Lambda, the instance or task role needs `secretsmanager:GetSecretValue` (or `ssm:GetParameter` and `kms:Decrypt`).

## Delinea (Secret Server)

Through the REST API: get a token, then read the `password` field of the secret. `SS_URL`, `SS_USER`, `SS_PASSWORD` and `SECRET_ID` come from your environment (ideally an application account).

```bash
passphrase_from_delinea() {
  token="$(curl -fsS "$SS_URL/oauth2/token" \
    -d grant_type=password --data-urlencode "username=$SS_USER" \
    --data-urlencode "password=$SS_PASSWORD" | jq -r .access_token)"
  curl -fsS -H "Authorization: Bearer $token" \
    "$SS_URL/api/v1/secrets/$SECRET_ID/fields/password" | jq -r .
}

eval "$(secret-env decrypt --passphrase-file <(passphrase_from_delinea) \
  MDP_PLAIN ~/.ssh/id_ed25519 "$MDP")"
```

The Delinea CLI (`tss`) or the DevOps Secrets Vault CLI can replace the two `curl` calls: any command that prints the passphrase on standard output fits the pattern. The field name (`password` here) depends on the secret template.

## Java keystore (JKS, PKCS12, JCEKS)

A Java keystore is a local file protected by its own password. The classic **JKS** format only holds private keys and certificates: it cannot store a passphrase. Use a **PKCS12** keystore (the default since Java 9) or **JCEKS**, which accept a password as a *secret key entry*. The `.p12` file then plays the role of the store.

Store the passphrase once. `keytool` asks for the passphrase to store, then for the keystore password (the first time, it creates the keystore):

```bash
keytool -importpass -alias secret-env-passphrase \
  -keystore secret-env.p12 -storetype PKCS12
keytool -list -keystore secret-env.p12 -storetype PKCS12     # shows the entry, never its value
```

`keytool` cannot print a secret entry, so a few lines of Java read it (Java 11 or newer runs a single source file directly). Save them as `ReadSecret.java`:

```java
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;

public class ReadSecret {
    public static void main(String[] args) throws Exception {
        // args: keystore file, alias. The keystore password comes from the environment.
        char[] storePassword = System.getenv("KEYSTORE_PASSWORD").toCharArray();
        KeyStore store = KeyStore.getInstance(new File(args[0]), storePassword);
        byte[] secret = store.getKey(args[1], storePassword).getEncoded();
        System.out.print(new String(secret, StandardCharsets.UTF_8));
    }
}
```

Then use it like any other store:

```bash
read -r -s -p "Keystore password: " KEYSTORE_PASSWORD; echo; export KEYSTORE_PASSWORD

eval "$(secret-env decrypt \
  --passphrase-file <(java ReadSecret.java secret-env.p12 secret-env-passphrase) \
  MDP_PLAIN ~/.ssh/id_ed25519 "$MDP")"
unset KEYSTORE_PASSWORD
```

- On a server, the keystore password has to come from somewhere too: a service account, a file readable only by the service, or another secret store from this page. A keystore only moves the problem unless that password is better protected than the key passphrase.
- `keytool -importpass` stores a *PBE* key, which Java may restrict to ASCII characters: prefer an ASCII passphrase for this store, and check the round trip once.
- To use a JKS file you already have, convert it: `keytool -importkeystore -srckeystore old.jks -destkeystore secret-env.p12 -deststoretype PKCS12`.

## Terraform

Terraform does not read a secret store for you in this flow, and anything it handles ends up in the state file. Two uses.

**1. Decrypt outside Terraform**, with the passphrase read from a store, and give Terraform only the value it needs through the environment. If a resource uses that value it is written to the state: protect the state backend.

```bash
eval "$(secret-env decrypt --passphrase-file <(az keyvault secret show \
    --vault-name my-vault --name secret-env-passphrase --query value -o tsv) \
  DB ~/.ssh/id_ed25519 "$MDP")"
TF_VAR_db_password="$DB" terraform apply
unset DB
```

**2. Keep the encrypted value in Terraform.** The ciphertext is not a secret by itself: carry it in a variable or an output and decrypt it where it is used.

```hcl
variable "encrypted_db_password" {
  type = string                # the secret-env value
}

output "encrypted_db_password" {
  value = var.encrypted_db_password
}
```

```bash
MDP="$(terraform output -raw encrypted_db_password)"
eval "$(secret-env decrypt --keyring MDP_PLAIN ~/.ssh/id_ed25519 "$MDP")"
```

If Terraform itself writes the passphrase to a store (`azurerm_key_vault_secret`, `aws_secretsmanager_secret_version`...), mark the variable `sensitive = true`, and remember that the value is in the state in clear text.

## PowerShell

PowerShell has no `<(...)`: use a temporary file, deleted in a `finally` block.

```powershell
$file = New-TemporaryFile
try {
    az keyvault secret show --vault-name my-vault --name secret-env-passphrase `
        --query value -o tsv | Set-Content -NoNewline $file
    secret-env decrypt --shell powershell --passphrase-file $file `
        MDP_PLAIN "$HOME/.ssh/id_ed25519" $env:MDP | Invoke-Expression
} finally {
    Remove-Item $file -Force
}
```

## Good practice

- Give the identity that reads the passphrase only that right, on that secret only.
- Keep the private key and its passphrase in different places: stealing one is then not enough.
- Never put the passphrase on the command line or in a variable that a log can print.
- Without a terminal and without `--passphrase-file` or `--keyring`, `secret-env` fails instead of waiting for input.
