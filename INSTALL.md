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

New pairings use a random key ID. Upgrading preserves existing IDs. If your old ID contains a host label, the relay can see that label in reply metadata. To replace the host identity and remove every registration, stop the daemon and use `kyreld pair --rotate` with your original host and relay options. Ordinary `pair` refuses to overwrite an existing identity in builds with multi-device support.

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

## Pair another device or hand off a session

These commands require a daemon with `kyreld devices` support. Check `kyreld --help` on the host. The original 1.0.5 release supports one phone. Stop that process before upgrading. Start the new daemon with the same private state directory to keep the host identity and original phone. Make a private backup first. Older versions cannot read the new roster safely.

With the daemon running, use a terminal signed in to the account that owns it. If you chose a custom socket or state directory, pass the same `--socket PATH` and `--state-dir DIR` to each command.

1. Run `kyreld devices list` to see the current fingerprints, then `kyreld devices add` to display the QR code and open registration for **one** additional device for five minutes.
2. Scan, compare the codes and register the new key over SSH as above. Use `kyreld devices cancel` to close an unused window. The initial setup stays available until the first device registers.
3. Run `kyreld devices list` again. Identify the new 24-character fingerprint by comparing the two lists. Several devices can have the same label. Up to eight independent devices can be paired.
4. In shared mode each device receives a separate encrypted delivery for new requests. The first valid answer settles the request for everyone. Run `kyreld devices handoff ID` to let one device answer and receive future deliveries. Replace `ID` with its fingerprint. Pending requests keep their original deadlines. Run `kyreld devices share` to resume shared delivery.
5. Run `kyreld devices revoke ID` to remove a device. Revoking the selected or last device pauses delivery. Use `share` or select another device after verifying the roster. A removed device can no longer answer, though copies it already received cannot be recalled.

For an interactive handoff, the work must already be running in tmux under this account. Run `kyreld devices handoff ID --tmux work`. On the receiving device, sign in via SSH and run `kyreld devices resume ID` within five minutes. This attaches to the existing session named `work` once, without forcing the first client off. Reissue the handoff if the daemon restarts or attachment fails. The selected device keeps approval responsibility until you change it.

The commands use your existing account permissions. The fingerprint only selects a device. It does not prove who is using the terminal. Any session with the same account access can manage the roster and use tmux. SSH credentials, biometric settings, terminal history and app state stay on their devices. Revoke a lost device’s SSH access separately.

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
