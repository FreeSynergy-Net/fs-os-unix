# fs-os-unix checklist

What is left to complete this repo (English; public, no internal notes).

- [ ] first landing: the branch `unreviewed/first-landing` is reviewed and landed
- [ ] 23.12. S1 (rpc 0.15.0 #7): crate `fs-os-unix-way`: `UnixWay` (listen, accept, connect), the private socket directory floor (0700, trusted-path check, never an abstract socket), the lock file; moved byte-for-byte from `fs-rpc` `transport/{unix,unix_dir,unix_way}.rs`, `git diff -M` shows only path and use lines changed; the stream reader (`SO_PEERCRED`) already sits in the port crate `fs-kernel-way`. Waits for the door to take `&dyn Way` (rpc step b: `Endpoint` and `System` removed).
- [ ] 23.12. S1 kit rows: the way kit of `fs-kernel-way` (taken address leaves the first listener alone, another user is skipped, connect to another user's server is `PermissionDenied`) runs on `UnixWay`; hand mutant for each row.
- [ ] 23.12. S1 security: file opens of the lock and the socket directory go through `SafeOpen` of `fs-kernel-os` once it is released (interfaces 0.8.6); until then they move unchanged.
- [ ] 23.12. S1 rows: two security rows on the exact head, golden wire capture byte-equal.
- [ ] 23.12. Android, macOS and iOS: `getpeereid` / `LOCAL_PEERCRED` for non-Linux Unix, one kit run per platform (card; Linux first).
- [x] 23.12. The dependencies on `fs-kernel-way` 0.15.0 and `fs-kernel-trusted-path` 0.14.5 are registry versions (the relative `[patch]` is gone); the crate builds and tests against the registry. The gate refuses a `.cargo/config.toml` only when it redirects crates or starts a program (`paths`, `[patch*]`, `[source*]`, compiler, wrapper, linker, runner); the registry and profile lines every repo of ours carries are allowed.
- [ ] Card (23.12.2026, #8): `find` opens the pidfd after the connect from the pid of `SO_PEERCRED`; use `SO_PEERPIDFD` (Linux 6.5) where the kernel has it, so the number is never reused between the two steps.
