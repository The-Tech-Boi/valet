Next: check shared unlock live in both directions, then open the pull request from `rust-rewrite` to `main`.

- Merged with `main`; tests and clippy pass.
- Unlocking valet through Bitwarden with Windows Hello works live.
- Shared unlock (no prompt, and valet unlocking Bitwarden) is tested only against a simulated app. It needs Vaultwarden 1.38 or later with `innovation-sprint-shared-unlock-part-2` on.
- The v0.2.0 release has none of this; cut v0.2.1 once it is on `main`.
