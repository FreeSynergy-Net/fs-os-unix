# Changelog

Version = tag (`v<x.y.z>`).

## Unreleased

- Added (AI-written, Claude Sonnet 5.5): the crate `fs-os-unix-peer` 0.1.0, the Unix and Linux family of the OS contract `fs-os-contract` (moved here from `fs-core-os`): `this_node()` (the node of this build, picked by the target), the Linux node (peer of a Unix socket, process image, trusted path and program, module folder, privilege, distro), the shared Unix node (private folder, key file, link kind), the apple node, `random`, `BootClock`, `local_link`, and the platform words (`PlatformWords`, `data/platform-words.txt`). The nodes implement the parts of `fs-os-contract`. The Android node is now only an away stand-in of the contract (it forwarded to the Linux node before; real Android code waits for its own family repo), so this crate no longer picks a Linux answer for an Android build. No re-export of the old names.

## 0.0.1

- Working version, only lightly tested, may change (AI-written, Claude Sonnet 5.5, c8; rpc 0.16.0 work item #7, slice S1): the crate `fs-os-unix-way`, the Unix socket as a `Way` of the port `fs-kernel-way`: `UnixWay` (listen, accept, connect), the private socket folder (0700, the folders above checked), the lock file, the cleanup of a stale socket, only this user's connections. Moved whole from `fs-rpc`.
- Added (additive; AI-written, Claude Sonnet 5.5, c11; rpc 0.16.0 work item #8): `UnixWay` implements the instances port and the stop request of `fs-kernel-way`. `Way::instances().find(at)` connects, takes the pid the kernel named for the connection (`SO_PEERCRED`) and holds the process by a PIDFD at once (Linux); `Instance::end` proves THROUGH the handle that the process is this user's, not this process and (when asked) the expected program file (`/proc/<pid>/exe` read while the pidfd is held, the process looked at again after the reads), and signals SIGTERM through the pidfd, never by the bare number. Other Unix systems answer `EndRefused::Unknown` (ask the person, nothing is ended). `Way::stop_signal()`: SIGTERM and SIGINT, registered at once (moved from fs-rpc). Open: the pid of the peer credentials is turned into a pidfd after the connect; a process that ends and whose number is reused in that gap would be held (`SO_PEERPIDFD`, Linux 6.5, closes it: a card). Rows `instances::tests`, `stop::tests`, `tests/instances.rs`.
