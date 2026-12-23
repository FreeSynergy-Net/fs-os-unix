# Changelog

Version = tag (`v<x.y.z>`).

## 0.0.1

- Working version, only lightly tested, may change (AI-written, Claude Sonnet 5.5, c8; rpc 0.16.0 work item #7, slice S1): the crate `fs-os-unix-way`, the Unix socket as a `Way` of the port `fs-kernel-way`: `UnixWay` (listen, accept, connect), the private socket folder (0700, the folders above checked), the lock file, the cleanup of a stale socket, only this user's connections. Moved whole from `fs-rpc`.
- Added (additive; AI-written, Claude Sonnet 5.5, c11; rpc 0.16.0 work item #8): `UnixWay` implements the instances port and the stop request of `fs-kernel-way`. `Way::instances().find(at)` connects, takes the pid the kernel named for the connection (`SO_PEERCRED`) and holds the process by a PIDFD at once (Linux); `Instance::end` proves THROUGH the handle that the process is this user's, not this process and (when asked) the expected program file (`/proc/<pid>/exe` read while the pidfd is held, the process looked at again after the reads), and signals SIGTERM through the pidfd, never by the bare number. Other Unix systems answer `EndRefused::Unknown` (ask the person, nothing is ended). `Way::stop_signal()`: SIGTERM and SIGINT, registered at once (moved from fs-rpc). Open: the pid of the peer credentials is turned into a pidfd after the connect; a process that ends and whose number is reused in that gap would be held (`SO_PEERPIDFD`, Linux 6.5, closes it: a card). Rows `instances::tests`, `stop::tests`, `tests/instances.rs`.
