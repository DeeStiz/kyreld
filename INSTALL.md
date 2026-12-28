# Set up kyreld

`kyreld` lets a paired phone answer permission requests from Claude Code and Codex on this computer. It also shows diffs, plans and your recent agent sessions in Kyrel. It runs only when you start it.

## 1. Install

Verify the detached checksum signature and archive digest before installation using the release instructions and a trusted signer. Use HTTPS for relay and reply URLs. Only local development on numeric loopback addresses may use HTTP. Use a dedicated state directory. The daemon restricts it to mode 0700 and replaces pairing data atomically with mode 0600.

Move `kyreld` to a folder on your `PATH`, then check it:

```sh
mkdir -p ~/.local/bin
mv kyreld ~/.local/bin/
kyreld status
```

## 2. Pair your phone

New pairings use a random key ID. Upgrading preserves existing IDs. If your old ID contains a host label, the relay can see that label in reply metadata. Stop the daemon and pair again to replace the old identity.

```sh
kyreld pair
kyreld serve
```

1. On iPhone, open the session menu in Kyrel and choose **Pair Host (QR)**. On Android, open Settings and choose **Manage Companion & QR Pairing**. Scan the code in the terminal.
2. Compare the six-digit code on both screens. Pair only if they match.
3. Connect to this computer over SSH in Kyrel, so the phone can send its key.

If Kyrel can't reach `kyreld`, check that `sshd_config` does not set `AllowTcpForwarding no`, `AllowStreamLocalForwarding no` or `DisableForwarding yes`. OpenSSH applies each of them to this connection.

Keep `kyreld serve` running. On Linux with systemd, this starts it when you sign in:

```sh
mkdir -p ~/.config/systemd/user
printf '[Service]\nExecStart=%%h/.local/bin/kyreld serve\nRestart=on-failure\n[Install]\nWantedBy=default.target\n' > ~/.config/systemd/user/kyreld.service
systemctl --user enable --now kyreld
```

## 3. Connect your agent

On non-production hosts, only simple, low-risk invocations of `ls`, `pwd`, `echo`, `whoami`, `id` and `uname` can be approved from the lock screen. Wrappers, shell syntax and other commands require you to unlock and review in Kyrel. Production hosts always require unlocked review.

**Claude Code.** Merge this into `~/.claude/settings.json`:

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

You can answer at the keyboard or on the phone. The first answer wins.

**Codex.** Merge this into `~/.codex/hooks.json`, then run `/hooks` in Codex to review and trust it:

```json
{
  "hooks": {
    "PermissionRequest": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "kyreld hook codex-cli permission-request", "timeout": 600, "statusMessage": "Waiting for your phone" }] }]
  }
}
```

Codex waits up to 120 seconds for the phone before it shows its own prompt. Add `--wait 30` to the command for a shorter wait.

## Remove it

Delete the hooks above, stop `kyreld serve`, then remove `~/.local/bin/kyreld` and `~/.config/kyreld`.
