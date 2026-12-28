#!/usr/bin/env bash
# Run locally after collecting archives. Never send the signing key to a builder.
set -euo pipefail
: "${KYREL_CHECKSUM_KEY:?set KYREL_CHECKSUM_KEY to a dedicated OpenSSH release key}"
: "${KYREL_ALLOWED_SIGNERS:?set KYREL_ALLOWED_SIGNERS to the trusted release signers file}"
if (( $# == 0 )); then
  echo "usage: sign-kyreld.sh ARCHIVE.tar.gz ..." >&2
  exit 2
fi
for archive in "$@"; do
  (
    name=$(basename "$archive")
    [[ "$name" == kyreld-*.tar.gz && "$name" != *[[:space:]]* ]] || exit 2
    key=$(realpath "$KYREL_CHECKSUM_KEY")
    signers=$(realpath "$KYREL_ALLOWED_SIGNERS")
    cd "$(dirname "$archive")"
    tmp=$(mktemp -d .kyreld-sign.XXXXXXXX)
    trap 'rm -rf "$tmp"' EXIT
    shasum -a 256 "$name" > "$tmp/checksum"
    cmp "$tmp/checksum" "$name.sha256"
    ssh-keygen -Y sign -f "$key" -n kyreld-release "$tmp/checksum"
    ssh-keygen -Y verify -f "$signers" -I kyreld -n kyreld-release -s "$tmp/checksum.sig" < "$tmp/checksum"
    mv "$tmp/checksum.sig" "$name.sha256.sig"
  )
done
