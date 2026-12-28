# Reporting security issues

Email contact@ldmcollc.com with the kyreld version, operating system, impact and a minimal reproduction using synthetic data. Keep reports private. Never include pairing files, live keys, session transcripts or real commands containing secrets.

Use the latest stable release. Verify the release signature before installation. Run the daemon as your own user with a dedicated private state directory. Anyone with access to that account may have access to its pairing keys and agent sessions. Only pair phones you control and compare both six-digit codes. Do not expose the local socket through a public TCP listener. Access to the host account or the private socket grants permission to manage device registration and delivery. Fingerprints identify devices within the roster. Revoking a device removes its ability to sign accepted decisions. Revoke its SSH access separately.

The workspace lockfile is checked against RustSec weekly and on lockfile changes. Release signing happens outside CI.
