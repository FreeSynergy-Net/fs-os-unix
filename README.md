# fs-os-unix

The Unix family of the FreeSynergy operating-system ladder: what only Unix can do behind the shared traits of `fs-kernel-os` and the way port `fs-kernel-way`. One crate per concern, beside each other in this repo; a root that wants only the way pulls no family code. AI participation: written with Claude (Sonnet 5.5) in the FreeSynergy sessions; every change is reviewed.

Crates (planned, see `CHECKLIST.md`): `fs-os-unix-way` (the Unix socket way: listen, accept, connect).

Pattern: Strategy (one way per kind of link) behind the port; this repo only implements it.
