Next: ask M8ven to re-scan valet; its score still describes the old Python version.

- v0.2.2 is the latest release: Git Bash's ssh, scp and git reach the keys in Bitwarden through valet. Checked on this PC with plain `ssh` against 14 hosts: 12 sign in, one refuses its key everywhere, one was offline.
- Not checked yet: what Git Bash's ssh does while Bitwarden is locked.
- The Bitwarden link uses an internal protocol (read from 2026.11). After a Bitwarden or Vaultwarden update, check `valet unlock` first.
