# fs-os-unix checklist

What is left to complete this repo (English; public, no internal notes).

- [ ] 28.12. `fs-os-unix-peer`: the sealed parts are implemented here and sealed by the hidden trait of `fs-os-contract`: not forgeable outside the family by a checked rule (card OS-4 in the checklist of fs-os), not by the compiler; the crate is not yet in the release workflow of this repo (`cargo-package`), add it with the first tag.
- [ ] 28.12. Android: the two rows that proved the Linux forwarding of the old Android node were dropped with it; when the Android family repo gives real parts, its rows start there.
- [ ] 28.12. `crates/fs-os-unix-peer/src/test_root_state.rs`: the row "a root-owned folder below the anchor" takes the first sub-folder; on a host where another user owns it the row fails. Pick a sub-folder the floor accepts.
- [ ] 28.12. `random` becomes a part of the node (card OS-9 in fs-os); `this_node()` for a non-Unix, non-harmony build still answers the root node (the windows family repo takes it).
- [ ] first landing: the branch `unreviewed/first-landing` is reviewed and landed
- [ ] 23.12. S1 (rpc 0.15.0 #7): crate `fs-os-unix-way`: `UnixWay` (listen, accept, connect), the private socket directory floor (0700, trusted-path check, never an abstract socket), the lock file; moved byte-for-byte from `fs-rpc` `transport/{unix,unix_dir,unix_way}.rs`, `git diff -M` shows only path and use lines changed; the stream reader (`SO_PEERCRED`) already sits in the port crate `fs-kernel-way`. Waits for the door to take `&dyn Way` (rpc step b: `Endpoint` and `System` removed).
- [ ] 23.12. S1 kit rows: the way kit of `fs-kernel-way` (taken address leaves the first listener alone, another user is skipped, connect to another user's server is `PermissionDenied`) runs on `UnixWay`; hand mutant for each row.
- [ ] 23.12. S1 security: file opens of the lock and the socket directory go through `SafeOpen` of `fs-kernel-os` once it is released (interfaces 0.8.6); until then they move unchanged.
- [ ] 23.12. S1 rows: two security rows on the exact head, golden wire capture byte-equal.
- [ ] 23.12. Android, macOS and iOS: `getpeereid` / `LOCAL_PEERCRED` for non-Linux Unix, one kit run per platform (card; Linux first).
- [x] 23.12. The dependencies on `fs-kernel-way` 0.15.0 and `fs-kernel-trusted-path` 0.14.5 are registry versions (the relative `[patch]` is gone); the crate builds and tests against the registry. The gate holds the `.cargo/config.toml` of a pushed tree to an ALLOW LIST (A3 M1): only the `[profile*]` tuning keys and `[registries.freesynergy] index` with exactly the one index of ours; any other table, key, dotted key or inline table is refused (the tool's own allow-list gate by C7 replaces this copy later).
- [ ] Card (23.12.2026, #8): `find` opens the pidfd after the connect from the pid of `SO_PEERCRED`; use `SO_PEERPIDFD` (Linux 6.5) where the kernel has it, so the number is never reused between the two steps.
- [ ] 25.12. Kernel wave (strategy ruling): this repo is NOT switched to the new interface (no shim rule). It is retired at count 0 together with `fs-kernel-way`; the way lives in `fs-os-linux` module `link`. Nothing is rewritten here; the retirement goes on the user delete list once no consumer names it.
- [ ] 25.12. Retire count: known consumers of `fs-os-unix-way` that must leave before count 0: fs-module-person (dev-dependency of crate fs-person-service, `tests/at_support/mod.rs`; moves to `fs-os-linux` feature `link`, `UnixWay`). Counted by the retired-count gate; this line is a note, the gate is the truth.
