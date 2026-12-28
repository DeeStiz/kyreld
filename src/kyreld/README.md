## Answer Claude Code from the phone

Pair a phone and keep `kyreld serve` running, then merge this into `~/.claude/settings.json`:

```json
{
  "hooks": {
    "PermissionRequest": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "kyreld hook claude-code permission-request", "timeout": 600 }] }],
    "PostToolUse": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "kyreld hook claude-code permission-settled" }] }],
    "PostToolUseFailure": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "kyreld hook claude-code permission-settled" }] }],
    "Stop": [{ "hooks": [{ "type": "command", "command": "kyreld hook claude-code permission-settled" }] }]
  }
}
```

Claude Code shows its own prompt while the hook waits, and the first answer wins. Claude Code 2.1.358 leaves the hook running after a local answer, so the `permission-settled` hooks withdraw the request from the phone.

- Only a decision signed by a currently authorized device produces output. The first accepted answer settles the request. See [device registration and handoff](../../INSTALL.md#pair-another-device-or-hand-off-a-session). A missing daemon, unpaired phone, timeout (`--wait`, 540 seconds by default), withdrawn request or error leaves the local prompt in charge.
- The phone receives the whole Bash command or tool input. Requests over 4 KiB, or with control, zero-width or bidirectional characters, stay on the host. So do questions and plan reviews.
- The risk level comes from the [command analyzer](../kyrel-guardrails/src/lib.rs). Destructive commands, every tool other than Bash and all requests on a `--production` host need an unlocked, in-app decision.
- The hook checks that the socket belongs to the user who owns the state directory. It cannot protect against other programs running as that user, including the agent itself.

## Answer Codex from the phone

Add this to `~/.codex/hooks.json`, then run `/hooks` in Codex to review and trust it. Codex skips the hook until you do.

```json
{
  "hooks": {
    "PermissionRequest": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "kyreld hook codex-cli permission-request", "timeout": 600, "statusMessage": "Waiting for your phone" }] }]
  }
}
```

The rules above apply, with these differences, observed in Codex 0.180.0:

- Codex holds its own prompt until the hook ends. The default wait is 120 seconds, so set `--wait` to suit how often you work at the keyboard.
- Without a phone decision, Codex continues with its own approval settings. Those may approve a request without asking you.
- Approving a command that Codex wants to run outside its sandbox always needs an unlocked, in-app decision. The phone names it.

## Relay delivery

Remote delivery needs a working relay. Without one, open the companion screen over SSH to answer.

Shell substitutions, grouping, redirection and ambiguous quoting require in-app review. This conservative check also applies when those characters are quoted literally. The daemon removes expired previews every 30 seconds and retains decisions and used request IDs until ten minutes after the request expires so waiting hooks can collect the result.
