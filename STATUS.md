Next: release v0.2.2 with SSH from Git Bash.

- SSH from Git Bash is merged: Git Bash's ssh, scp and git reach the keys in Bitwarden through valet. Installed on this PC and checked with plain `ssh` against 14 hosts: 12 sign in, one refuses its key everywhere, one was offline.
- v0.2.1 is the latest release. Ask M8ven to re-scan: its score still describes the old Python version.
- The Bitwarden link uses an internal protocol (read from 2026.11). After a Bitwarden or Vaultwarden update, check `valet unlock` first.
