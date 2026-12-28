# Agent passkey sign-in, version 1

Application messages of `palladin.inject-provider.v1`, carried in an authenticated
`operation.request` after `prepare` (see `../operations-v1` and `../v2`). The browser
extension keeps a byte-identical copy at `tests/fixtures/protocol/agent-passkey-v1.json`.

1. `passkey.arm` (runtime to extension): arm the prepared tab and document for the
   Grant's `rpId`. The extension answers with `passkey.request` once the first
   explicit (non-conditional) `navigator.credentials.get` of that document for that
   `rpId` arrives, or with `timeout` (2 minutes), `navigated` (any navigation, another
   document or another rpId), `rejected` or `provider-unavailable`. Later requests in
   that time go to the member, never to the Agent.
2. `passkey.request` carries the browser-authored `origin`, the `rpId` the extension
   authorized for it, the `clientDataJSON` the extension built, and the page's
   `allowCredentials`. The runtime checks HTTPS, the origin against the Grant's
   `rpId` and the client data, then signs over its SHA-256 hash.
3. `passkey.answer` (runtime to extension) carries only the assertion, or `null` to
   end the page's call with `NotAllowedError` and without the browser's own prompt.
   The extension replies `passkey.answered` with `delivered` or `rejected`.

The private key never reaches the extension or the page. Unknown fields fail closed.
