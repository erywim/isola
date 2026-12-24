## Summary
Briefly describe what this PR changes and why.

## Related Issues
Closes #

## Changes
-
-

## Verification
- [ ] `pnpm build` passes
- [ ] `cargo check --manifest-path src-tauri/Cargo.toml --tests` passes
- [ ] `cargo test --manifest-path src-tauri/Cargo.toml --lib` passes
- [ ] Tested manually on macOS (if UI / system guard behavior changed)

## Security Checklist
- [ ] Preserves fail-closed guarantees (no `direct` outbound fallback for protected accounts)
- [ ] No proxy secrets, tokens, emails, or binaries committed or exposed to unredacted UI/logs
