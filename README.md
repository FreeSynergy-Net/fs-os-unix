# fs-os-unix

The Unix family of the FreeSynergy operating-system ladder, as the crate `fs-os-unix-peer`: the node of the Unix and Linux families behind the parts of `fs-os-contract` (private folder, key file, output folder, module folder, service files, boot clock, link ends). AI participation: written with Claude (an AI assistant).

The socket way (listen, accept, connect, the lock, the private socket folder) lives in `fs-os-linux`, module `link`; the old crate `fs-os-unix-way` is gone from this repo.

Pattern: Strategy (one node per family) behind the contract; this repo only implements it.
