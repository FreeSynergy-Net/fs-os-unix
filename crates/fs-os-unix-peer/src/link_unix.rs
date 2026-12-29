//! The Unix stream as a link: the first node-made `Duplex`.
//!
//! Pattern: Adapter - a connected `UnixStream` is wrapped in a local type that is a `Duplex`; its own descriptor is the `end` the peer part
//! reads. Only the `fs-os-*` family implements the sealed trait (a tool check keeps it so), so no other crate hands the connector a stream
//! that lies about its end.

use std::io::{self, Read, Write};
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;

use fs_core_os::Duplex;
use fs_core_os::OsBorrowed;
use fs_core_os::sealed::Sealed;

/// A connected local stream of the Unix families.
pub(crate) struct UnixLink(pub(crate) UnixStream);

impl Read for UnixLink {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.read(buffer)
    }
}

impl Write for UnixLink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl Sealed for UnixLink {}

impl Duplex for UnixLink {
    fn end(&self) -> OsBorrowed<'_> {
        self.0.as_fd()
    }

    fn set_read_bound(&mut self, bound: Option<std::time::Duration>) -> io::Result<()> {
        self.0.set_read_timeout(bound)
    }

    fn set_write_bound(&mut self, bound: Option<std::time::Duration>) -> io::Result<()> {
        self.0.set_write_timeout(bound)
    }
}
