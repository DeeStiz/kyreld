# Release kyreld

The daemon has its own version and tag history. Change the workspace version in Cargo.toml and VERSION together, then refresh Cargo.lock. Run the checks in the Check workflow and confirm the RustSec audit on the reviewed commit.

1. Tag the reviewed main commit with `v` followed by VERSION. Push that tag to stage the two Linux archives. The workflow can also be run manually. Download the artifact for that exact commit into a clean dist directory. Do not sign unreviewed workflow outputs.
2. From the same revision on a Mac with Rust, Python 3, Xcode and a Developer ID Application certificate, run `bash scripts/package-kyreld.sh macos dist`. Use the kyrel-notary keychain profile or set KYREL_NOTARY_PROFILE. Alternatively, supply ASC_API_KEY_PATH, ASC_API_KEY_ID and ASC_API_ISSUER_ID locally. The script submits the universal binary to Apple and waits for acceptance.
3. Verify the expected names, archive contents, architecture and CLI version. Set KYREL_CHECKSUM_KEY to the dedicated OpenSSH private key kept outside the checkout. Run the following locally.

```sh
export KYREL_ALLOWED_SIGNERS="$PWD/allowed_signers"
bash scripts/sign-kyreld.sh dist/kyreld-*.tar.gz
```

4. Attach the three archives, three checksums and three signatures to a draft GitHub release for that tag. Publish after checking the complete set. Download and verify the published assets using the README instructions.

Never upload the private signing key to a worker or GitHub. Keep a protected offline backup. Announce key rotations through an independent trusted channel.
