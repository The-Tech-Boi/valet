Next: open the pull request from `rust-rewrite` to `main`, then release v0.2.1.

- v0.2.0 cannot sign in to Vaultwarden 1.38 or later (the server now requires a client version header); fixed on this branch, so the release is due.
- Unlocking valet from an unlocked Bitwarden works live with no prompt, about half a second. Windows Hello works live as the fallback.
- Still to check live: with both locked, one unlock in valet also unlocks Bitwarden.
- Merged with `main`; tests and clippy pass.
