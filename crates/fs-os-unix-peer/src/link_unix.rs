//! The Unix stream as a link: the first node-made `Duplex`.
//!
//! Pattern: Adapter - a connected `UnixStream` is wrapped in a local type that is a `Duplex`; its own descriptor is the `end` the peer part
//! reads. Only the `fs-os-*` family implements the sealed trait (a tool check keeps it so), so no other crate hands the connector a stream
//! that lies about its end.

use std::io::{self, Read, Write};
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;
use std::time::Duration;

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

    /// A socket receive timeout (`SO_RCVTIMEO`); the standard library refuses a zero bound, so a zero bound never means "unbounded".
    fn set_read_bound(&mut self, bound: Option<Duration>) -> io::Result<()> {
        self.0.set_read_timeout(bound)
    }

    /// A socket send timeout (`SO_SNDTIMEO`); a zero bound is refused as for the read bound.
    fn set_write_bound(&mut self, bound: Option<Duration>) -> io::Result<()> {
        self.0.set_write_timeout(bound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;
    use std::time::Instant;

    fn pair() -> (UnixLink, UnixStream) {
        let (one, two) = UnixStream::pair().expect("pair");
        (UnixLink(one), two)
    }

    #[test]
    fn a_silent_peer_ends_a_read_at_the_bound() {
        let (mut mine, _silent) = pair();
        mine.set_read_bound(Some(Duration::from_millis(150)))
            .expect("bound");
        let started = Instant::now();
        let error = mine.read(&mut [0_u8; 1]).expect_err("nothing was sent");
        assert!(matches!(
            error.kind(),
            ErrorKind::WouldBlock | ErrorKind::TimedOut
        ));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_read_bound_changes_between_calls_and_can_be_lifted() {
        let (mut mine, mut other) = pair();
        mine.set_read_bound(Some(Duration::from_millis(100)))
            .expect("short");
        mine.set_read_bound(Some(Duration::from_secs(5)))
            .expect("long");
        other.write_all(b"x").expect("send");
        let mut byte = [0_u8; 1];
        mine.read_exact(&mut byte).expect("read within the bound");
        assert_eq!(&byte, b"x");
        mine.set_read_bound(None).expect("lifted");
    }

    #[test]
    fn a_zero_bound_is_refused_not_silently_unbounded() {
        let (mut mine, _other) = pair();
        assert!(mine.set_read_bound(Some(Duration::ZERO)).is_err());
        assert!(mine.set_write_bound(Some(Duration::ZERO)).is_err());
    }

    #[test]
    fn a_write_bound_can_be_set_and_lifted() {
        let (mut mine, _other) = pair();
        mine.set_write_bound(Some(Duration::from_millis(100)))
            .expect("set");
        mine.set_write_bound(None).expect("lifted");
    }
}
