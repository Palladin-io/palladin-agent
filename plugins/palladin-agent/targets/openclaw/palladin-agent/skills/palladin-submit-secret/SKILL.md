---
name: palladin-submit-secret
description: Save a new or rotated secret to Palladin as a pending submission that a human approves in Palladin Inbox, without the value entering the model context. Use when you create an account, API key, service-account key or token, rotate a password, or need to store a credential the user will type or a provider CLI issues. Do not use to read, reveal or copy an existing secret.
---

# Palladin Submit Secret

`palladin submit new` proposes a new Entry; `palladin submit update` proposes a new secret or
fields for an Entry you were granted. The runtime encrypts the values for this Agent and the
organization approver. Nothing is stored until a reviewer approves it in Palladin Inbox. The
result contains only the submission status and ID, never a value.

Use the profile from [connection setup](references/connection-setup.md) on every CLI call
(`--id <profile>`) and MCP call (`profile`). Never put a secret in an argument, an environment
variable, a file you write, or your reply.

## Choose the source

Exactly one source per submission:

| Source | Use when | Surface |
|---|---|---|
| `--generate` | You set a new password on a site or service. | CLI |
| `--from-prompt` | The user types an existing secret themselves. | CLI, interactive terminal only |
| `--from-browser '<plan>'` | The values are visible in a prepared browser tab. | CLI |
| `--from-command -- <argv>` | A provider CLI issues the secret (API key, service-account key, token). | CLI, MCP `submit_from_command` |

- **Generate.** `--length`, `--classes`, `--require` and `--symbols` match the site's password
  rules. Generate first, then set the password on the site with `palladin inject --submission <id>`.
- **Prompt.** Piped stdin is refused. Ask the user to run the command in their own terminal; do
  not drive the prompt through a pseudo-terminal or script.
- **Browser.** Follow the capture plan format in the runtime documentation. The plan holds
  selectors only, never values.
- **Command.** The runtime runs the program itself, without a shell, with no stdin and with stderr
  discarded, for at most 120 seconds and 64 KiB of output. The reviewer sees that the value came
  from a command you chose and the program name. Run only a command that issues a new secret for
  this task. Never use it to copy an existing secret you were not given, such as `cat`, `printenv`,
  a keychain export, or another password manager. It is unavailable on Windows and Linux Hardened,
  where child processes must run through the isolated executor; use `--from-prompt` there.

## Map command output

Without `--output-field` the whole output, without trailing newlines, is the secret. Otherwise give
`TARGET` or `TARGET=JSON_POINTER` (RFC 6901), once per target, with exactly one `secret`:

- `secret` — the password or key value; `username` — credential username; `notes` — Entry notes.
- `secret=` (empty pointer) stores the whole JSON document, compacted.
- If the program writes the secret to a file, put `{palladin-secret-file}` once in its arguments,
  alone or inside one (`--out={palladin-secret-file}`). The runtime substitutes a path in a private
  temporary directory, reads the file and removes it.
- Prefer machine-readable output (`--output json`, `--format=json`) over text with messages around
  the secret.

## Examples

```sh
# GCP service-account key (JSON file written by gcloud)
palladin --id <profile> submit new --type key --label "Deploy SA key" --from-command \
  --output-field secret= -- \
  gcloud iam service-accounts keys create {palladin-secret-file} --iam-account deploy@project.iam.gserviceaccount.com

# AWS IAM access key: key ID as username, secret access key as password
palladin --id <profile> submit new --type credential --label "CI access key" --from-command \
  --output-field username=/AccessKey/AccessKeyId \
  --output-field secret=/AccessKey/SecretAccessKey -- \
  aws iam create-access-key --user-name ci --output json

# Rotate a granted key
palladin --id <profile> submit update --type key --vault <vault-id> --entry <entry-id> \
  --from-command -- openssl rand -hex 32

# New website password
palladin --id <profile> submit new --type credential --label "Example" \
  --url https://example.com --username agent@example.com --generate --length 32
```

MCP equivalent of the AWS example:

```json
{"profile":"<profile>","kind":"new","type":"credential","label":"CI access key",
 "command":["aws","iam","create-access-key","--user-name","ci","--output","json"],
 "outputFields":[{"target":"username","pointer":"/AccessKey/AccessKeyId"},
                 {"target":"secret","pointer":"/AccessKey/SecretAccessKey"}]}
```

A new credential needs a username: pass `--username` (MCP `username`) or map `username`.

## After submitting

- A saved result is pending. Tell the user to approve it in Palladin Inbox; check it with
  `palladin submit status <id>`.
- If the result reports that the command completed but the submission was not saved, the issued
  secret exists only at the provider and its value is gone. Tell the user to revoke it there. Do
  not run the command again until they decide.
- If Palladin did not confirm the save and returned a submission ID, check
  `palladin submit status <id>` before any retry.
- `approver-key-untrusted` needs the user: only they can verify and re-trust the approver key.
