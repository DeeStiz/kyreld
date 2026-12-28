# kyreld

Run kyreld on a Mac or Linux host to review Claude Code and Codex permission requests from Kyrel over SSH. You can also read recent agent sessions, inspect diffs and review Markdown plans. The daemon is optional and runs under your user account. The mobile apps are separate.

## Install a verified download

Choose the [latest release](https://github.com/DeeStiz/kyreld/releases/latest) for your host. Linux archives are provided for x86_64 and aarch64. One macOS archive covers Apple silicon and Intel. Download the archive, its `.sha256` file and its `.sha256.sig` signature into the same directory.

Use OpenSSH with the [release signer](allowed_signers) from a trusted checkout. Compare the key fingerprint with a copy you trust before first use. The initial Ed25519 fingerprint is `SHA256:5BnrsdrjoO3hfZVxldkSHUCwZvMm6sO6rSfdA3Olbxk`. Set the archive name for your platform.

```sh
archive=kyreld-1.0.5-universal-apple-darwin.tar.gz
ssh-keygen -Y verify -f allowed_signers -I kyreld -n kyreld-release \
  -s "$archive.sha256.sig" < "$archive.sha256" &&
  shasum -a 256 "$archive" | cmp - "$archive.sha256" &&
  tar -xzf "$archive"
```

After verification, enter the extracted directory and follow [installation, pairing and hook setup](INSTALL.md). Remote notification delivery needs a separately configured relay. The SSH connection works without one.

The current source also supports [multiple devices and tmux handoff](INSTALL.md#pair-another-device-or-hand-off-a-session). Use `kyreld --help` to check whether an installed binary supports the `devices` commands.

## Build from source

Use stable Rust 1.89 or later, a C compiler, CMake and a platform SDK. Run from this repository's root.

```sh
cargo test --locked --workspace
cargo build --locked --release -p kyreld
./target/release/kyreld --version
```

The [daemon hook guide](src/kyreld) uses [kyrel-protocol](src/kyrel-protocol) for messages and pairing and [kyrel-guardrails](src/kyrel-guardrails) for command classification and redaction. See [security reporting](SECURITY.md) and [release instructions](RELEASING.md).

All three crates are available under either the [MIT license](LICENSE-MIT) or [Apache License 2.0](LICENSE-APACHE), at your option. Third-party dependencies retain their own licenses.
