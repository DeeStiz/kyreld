#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$root/target"
tmp=$(mktemp -d "$root/target/sign-test.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
export KYREL_CHECKSUM_KEY="$tmp/key" KYREL_ALLOWED_SIGNERS="$tmp/allowed"
ssh-keygen -q -t ed25519 -N '' -f key
printf 'kyreld %s\n' "$(cat key.pub)" > allowed
archive=kyreld-test.tar.gz
echo sample > "$archive"
shasum -a 256 "$archive" > "$archive.sha256"
"$root/scripts/sign-kyreld.sh" "$archive"
test -s "$archive.sha256.sig"
echo changed >> "$archive"
if "$root/scripts/sign-kyreld.sh" "$archive"; then exit 1; fi
shasum -a 256 "$archive" > "$archive.sha256"
if ssh-keygen -Y verify -f allowed -I kyreld -n kyreld-release -s "$archive.sha256.sig" < "$archive.sha256"; then exit 1; fi
