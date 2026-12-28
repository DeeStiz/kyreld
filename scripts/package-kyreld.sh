#!/usr/bin/env bash
# Builds the kyreld downloads. Usage:
#   scripts/package-kyreld.sh linux DIR   # static x86_64 and aarch64 builds, needs podman or docker
#   scripts/package-kyreld.sh macos DIR   # universal build, signed with Developer ID and notarized
#
# macos uses the notarytool keychain profile named in KYREL_NOTARY_PROFILE (default: kyrel-notary) and
# sends the binary to Apple. Each run writes archives and one .sha256 file per archive to DIR.
# Before distribution, sign the staged checksums locally with scripts/sign-kyreld.sh.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUST_IMAGE="docker.io/library/rust:1.100-bookworm"
mode="${1:?usage: package-kyreld.sh linux|macos DIR}"
mkdir -p "${2:?usage: package-kyreld.sh linux|macos DIR}"
OUT="$(cd "$2" && pwd)"
VERSION="$(head -n1 "${ROOT_DIR}/VERSION")"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT
cd "${ROOT_DIR}"

# Upstream licenses must travel with the binary. Reads the resolved graph, so it follows Cargo.lock.
notices() {
  cargo metadata --locked --format-version 1 --filter-platform "$1" | "${PYTHON:-python3}" -c '
import glob, json, os, sys
meta = json.load(sys.stdin)
nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
packages = {p["id"]: p for p in meta["packages"]}
todo = [i for i, p in packages.items() if p["name"] == "kyreld"]
seen = set()
while todo:
    node = todo.pop()
    if node in seen:
        continue
    seen.add(node)
    todo += [d["pkg"] for d in nodes[node]["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]
for package in sorted((packages[i] for i in seen if packages[i]["source"]), key=lambda p: p["name"]):
    folder = os.path.dirname(package["manifest_path"])
    files = sorted(f for name in ("LICEN[CS]E*", "COPYING*", "NOTICE*") for f in glob.glob(os.path.join(folder, name)) if os.path.isfile(f))
    print("=" * 78, package["name"] + " " + package["version"], package["license"] or "", package["repository"] or "", sep="\n")
    if not files:
        print("(No license file in the published crate.)")
    for path in files:
        print("\n" + open(path, encoding="utf-8", errors="replace").read())
'
}

pack() { # target binary
  local name="kyreld-${VERSION}-$1"
  mkdir -p "${WORK}/${name}"
  cp "$2" LICENSE-MIT LICENSE-APACHE "${WORK}/${name}/"
  cp INSTALL.md "${WORK}/${name}/README.md"
  cp "${WORK}/notices.txt" "${WORK}/${name}/THIRD_PARTY_LICENSES.txt"
  tar -C "${WORK}" -czf "${OUT}/${name}.tar.gz" "${name}"
  (cd "${OUT}" && { sha256sum "${name}.tar.gz" 2>/dev/null || shasum -a 256 "${name}.tar.gz"; } >"${name}.tar.gz.sha256")
}

case "${mode}" in
  linux)
    engine="$(command -v podman || command -v docker)"
    "${engine}" run --rm --cpus 4 -v "${ROOT_DIR}:/src:ro" -v "${OUT}:/out" "${RUST_IMAGE}" \
      bash /src/scripts/package-kyreld.sh linux-in-container /out
    ;;
  linux-in-container)
    apt-get -qq update && apt-get -qq install -y python3-venv >/dev/null
    python3 -m venv "${WORK}/venv"
    "${WORK}/venv/bin/pip" -q install ziglang==0.15.2 cargo-zigbuild==0.25.1
    export PATH="${WORK}/venv/bin:${PATH}" CARGO_TARGET_DIR="${WORK}/target"
    for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl; do
      rustup -q target add "${target}"
      cargo zigbuild --release --locked -p kyreld --target "${target}"
      notices "${target}" >"${WORK}/notices.txt"
      pack "${target}" "${CARGO_TARGET_DIR}/${target}/release/kyreld"
    done
    ;;
  macos)
    # Homebrew's rustc may come first on PATH, and it cannot build for x86_64.
    RUSTC="$(rustup which rustc)"
    export RUSTC MACOSX_DEPLOYMENT_TARGET=13.0 CARGO_TARGET_DIR="${ROOT_DIR}/target"
    export RUSTFLAGS="--remap-path-prefix=$HOME=/build" COPYFILE_DISABLE=1
    for target in aarch64-apple-darwin x86_64-apple-darwin; do
      rustup -q target add "${target}"
      cargo build --release --locked -p kyreld --target "${target}"
    done
    lipo -create -output "${WORK}/kyreld" target/{aarch64,x86_64}-apple-darwin/release/kyreld
    xcrun strip -S "${WORK}/kyreld"
    if LC_ALL=C grep -aFq "$HOME/" "${WORK}/kyreld"; then echo "local path in binary" >&2; exit 1; fi
    codesign --force --options runtime --timestamp --identifier app.kyrel.kyreld --sign "Developer ID Application" "${WORK}/kyreld"
    codesign --verify --strict --verbose=2 "${WORK}/kyreld"
    ditto -c -k "${WORK}/kyreld" "${WORK}/notarize.zip"
    auth=(--keychain-profile "${KYREL_NOTARY_PROFILE:-kyrel-notary}")
    if [[ -n "${ASC_API_KEY_PATH:-}" ]]; then
      auth=(--key "$ASC_API_KEY_PATH" --key-id "$ASC_API_KEY_ID" --issuer "$ASC_API_ISSUER_ID")
    fi
    xcrun notarytool submit "${WORK}/notarize.zip" \
      "${auth[@]}" --wait | tee "${WORK}/notary.log"
    grep -q 'status: Accepted' "${WORK}/notary.log"
    notices aarch64-apple-darwin >"${WORK}/notices.txt"
    pack universal-apple-darwin "${WORK}/kyreld"
    ;;
  *)
    echo "unknown mode: ${mode}" >&2
    exit 2
    ;;
esac
ls -l "${OUT}"
