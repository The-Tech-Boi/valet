Next: restart Bitwarden and run `valet unlock` to check shared unlock live, then open the pull request from `rust-rewrite` to `main`.

- The vault server now runs Vaultwarden 1.38.0 with `innovation-sprint-shared-unlock-part-2` on.
- Unlocking valet through Bitwarden with Windows Hello works live.
- Shared unlock (no prompt, and valet unlocking Bitwarden) has not run live: Bitwarden was started before the server change and does not share yet.
- Merged with `main`; tests and clippy pass. The v0.2.0 release has none of this; cut v0.2.1 once it is on `main`.
