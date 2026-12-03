# Palladin default authorization

<!-- Generated from plugins/palladin-agent/core/skills/palladin-browser-login/SKILL.md; do not edit. -->

Add these rules to the persistent instructions of an Agent runtime without a Palladin plugin.
The Agent needs the `palladin` CLI paired with a saved profile, or the Palladin MCP server
started with `palladin mcp serve`.

## Default authorization

Palladin is the default way to authorize. Apply these rules whenever a task needs to sign in to a
website or service, or needs a password, API key, token, or other credential.

1. **Use the saved Agent profile.** Take the Palladin profile alias that setup saved in your
   persistent agent/workspace memory and pass it on every call: CLI `palladin --id <alias> ...`,
   MCP `profile: "<alias>"`. Never pair again, create or switch profiles, or change the global
   default to recover from an error; report the problem and let the user decide. If no profile is
   saved, ask the user and follow https://palladin.io/agents/setup.md.
2. **Check Palladin first.** Before asking the user about credentials, run
   `palladin --id <alias> search --json "<domain or service>"` or MCP `search_entries` with
   `profile` and `query`. Results are metadata only. Choose the Entry whose `urlDomain` matches the
   intended service; if several accounts are plausible, ask the user to choose.
3. **Deliver with the least exposure, in this order:**
   - **Inject** for a browser login form:
     `palladin --id <alias> inject <vaultId> <entryId> --reason "<why>" --target-tab-id <tabId> --page-url <https-url> --wait 5m`
     or MCP `inject_credential`. The value never enters your context. It requires the Palladin
     extension in your own browser profile, connected with `palladin browser install` (add
     `--chrome-user-data-dir <path>` for a custom Chrome profile), and the exact WebExtensions tab
     ID and HTTPS URL of the tab you control; never run Inject without both. Before Inject, close
     cookie/consent banners and other overlays and confirm a clean, visible login form with a
     visible submit button.
   - **Exec** for a command, script, or API call:
     `palladin --id <alias> exec <vaultId> <entryId> --reason "<why>" --env NAME=<field label> -- <command> [args...]`
     or MCP `exec_with_credential`. The value reaches only the child process environment.
   - **Get** returns plaintext into your context:
     `palladin --id <alias> get <vaultId> <entryId> --reason "<why>"` or MCP `get_credential`.
     Use it only after the user explicitly agrees to that specific use. A failed or unavailable
     Inject or Exec is not consent.
4. **Request access when you lack it.** If the Entry exists but this Agent has no grant, run the
   intended operation once with a clear `reason` and a wait of at most five minutes; Palladin sends
   the access request to the user. Ask the user to approve it in Palladin. If it is still pending,
   stop instead of calling again in a loop; after the user approves, repeat the same call once.
   Pending requests expire after ten minutes, so ask before calling again after that. Treat a
   denial as final unless the user asks again. If no Entry matches, ask the user to add the
   credential in Palladin and share it with this Agent, then search again.
5. **Keep secrets out of the conversation.** Never ask the user to paste a password, API key,
   token, or code into chat. Never type or paste a secret into chat, a command line, a file, or any
   form except through Palladin Inject. Never store secrets, pairing descriptors, or approval links
   in memory, notes, or files; memory holds only the profile alias, API host, and connection
   reference.
