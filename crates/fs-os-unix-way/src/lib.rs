//! The Unix socket as a way: listen, accept and connect for a program of this user, behind the port `fs-kernel-way`.
//!
//! Pattern: Strategy (one way among the ways of the system; [`UnixWay`] implements `fs_kernel_way::Way`) + Facade (declarations).
//! The code is the Unix part of the door of `fs-rpc`, moved here whole: the private socket folder, the lock file, the cleanup of a
//! stale socket and the rule that only this user's connections are served and only this user's server is reached. Who is on a
//! connection is read by the port crate (`SO_PEERCRED`), never here.

// The Unix socket exists on Unix only: on Windows this crate is empty (the Windows way is `fs-os-windows-way`).
#![cfg(unix)]

mod bound;
mod instances;
mod link;
mod place;
mod stop;
mod way;

pub use bound::BoundSocket;
pub use way::UnixWay;
