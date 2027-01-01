Next: run `valet install` from the `ssh-agent-bridge` build, then open its pull request.

- Branch `ssh-agent-bridge`: Git Bash's ssh, scp and git reach the keys in Bitwarden through valet. Checked against 12 real hosts: 11 sign in (2 before); the last one refuses its key everywhere.
- Installing it adds one `Include` line to `~/.ssh/config`; not installed on this PC yet.
- v0.2.1 is the latest release. Ask M8ven to re-scan: its score still describes the old Python version.
- The Bitwarden link uses an internal protocol (read from 2026.11). After a Bitwarden or Vaultwarden update, check `valet unlock` first.
