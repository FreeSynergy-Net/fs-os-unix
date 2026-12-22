# Changelog

Version = tag (`v<x.y.z>`).

## Unreleased

## 0.0.1

- Working version, only lightly tested, may change (AI-written, Claude Sonnet 5.5, c8; rpc 0.16.0 work item #7, slice S1): the crate `fs-os-unix-way`, the Unix socket as a `Way` of the port `fs-kernel-way`: `UnixWay` (listen, accept, connect), the private socket folder (0700, the folders above checked), the lock file, the cleanup of a stale socket, only this user's connections. Moved whole from `fs-rpc`.
