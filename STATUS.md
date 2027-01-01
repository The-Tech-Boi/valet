Next: decide between fingerprint unlock (works now) and prompt-free shared unlock (needs Vaultwarden 1.38 and a server flag).

- On this branch, installed but not committed: unlock through the Bitwarden app, SSH key items, vault re-sync on listing, `ssh_exec` off unless `VALET_SSH=yes`.
- `rust-rewrite` is 2 commits behind `main` (README badge, tool hints); merge `main` in before committing.
- The v0.2.0 release has none of the above; cut v0.2.1 once this lands.
- Shared unlock, which also unlocks Bitwarden from valet, is built and tested only against a simulated app; it has not run live.
