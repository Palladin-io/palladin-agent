# Agent submission payload v3 (CVT-763)

Payload v3 is payload v2 plus one required, authenticated provenance field. It is
carried inside the unchanged v1 transport, identity, AEAD, signatures and DEK
wrappers. The encrypted payload schema is `palladin.agent-submission-payload.v3`.
Frozen v1 and v2 readers reject it; v3 approval requires a compatible panel.
Existing v1 and v2 fixtures are unchanged.

Every v2 rule applies unchanged: required and optional fields, sparse updates,
custom fields, TOTP rules, limits, NFC, the 32768-byte canonical plaintext limit,
and fail-closed handling of unknown keys at every level. The only addition is the
required top-level `secretSource` object.

## Secret source `command-output`

This revises the v1 `forbiddenSecretSources` entry
`stdout-of-another-process-started-by-the-model` for v3 payloads only, by
product-owner decision of 2026-11-29. An Agent may propose a secret that a
provider CLI issues, such as a new service-account key, access key or token,
when all of the following hold:

- the native runtime, not the model, starts the program directly from an argv
  list without a shell, with stdin closed;
- the runtime reads the secret only from that process's stdout or from a private
  temporary file whose path the runtime substitutes into the argv, and deletes
  that file before the result is reported;
- neither stdout, stderr nor the file contents reach the model, a tool result,
  a log or persistent storage; the Agent result is the value-free v1 result;
- the payload carries `secretSource` so the approver learns that the value came
  from a command chosen by the Agent.

`secretSource` is `{ "kind": "command-output", "program": <string> }`. `kind` has
the single value `command-output`; any other value or extra key is rejected.
`program` is the final path component of the executed program, 1–128 bytes
matching `^[A-Za-z0-9][A-Za-z0-9._+-]*$`. It identifies the program for the
approver; it is not a capability and not proof of what the program did.

A v3 payload without `secretSource` is rejected. Values from the runtime
generator, protected human input or protected browser capture keep using v1 or
v2 payloads unchanged.

Readers must show approvers a warning, before approval, that the secret came
from the named program run by the Agent and that the Agent chose the command.
The accepted residual risk is that a manipulated Agent selects a program that
emits a value known to an attacker; the approver's informed decision is the
final control. Because `secretSource` is inside the authenticated payload, the
backend cannot add, remove or alter it without failing payload authentication.

The model may supply label, description, credential username and URL as
literals, as in v1. Secret-bearing content (`password`, key `value`, `notes`,
custom field values) comes only from the command output.

This additive contract is a draft until its protocol and consumer pull requests
are reviewed and merged. Deploy compatible readers before enabling v3 producers.
Readers explicitly dispatch on the authenticated payload schema and never treat
an unknown payload version as v1 or v2.

## Synthetic cross-language fixture

`fixture.json` is generated only by `generate-fixture.mjs`; never edit it by hand.
Regenerate using `npm run generate:fixture:v3 --prefix contracts/agent-submission`
and verify with `npm test --prefix contracts/agent-submission`.

The fixture reuses v1's synthetic identity and DEK wrappers, then re-encrypts and
signs a v3 payload with deterministic fixture-only material. Never use any
fixture key, secret or nonce outside conformance tests.
