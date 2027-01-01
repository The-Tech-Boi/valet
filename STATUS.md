Next: merge `rust-rewrite` into `main`, then release v0.2.1.

- v0.2.0 cannot sign in to Vaultwarden 1.38 or later (the server now requires a client version header); fixed on this branch, so the release is due.
- Shared unlock works live in both directions: an unlocked Bitwarden opens valet with no prompt, and unlocking valet opens a locked Bitwarden.
- Merged with `main`; tests and clippy pass.
