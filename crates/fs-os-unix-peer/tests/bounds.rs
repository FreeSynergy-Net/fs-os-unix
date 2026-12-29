//! The two bounds of the Unix link on a real socket pair: a silent peer ends a read near the bound, a lifted bound blocks again, a zero
//! bound is refused, and a write that cannot go ends at its bound.
//!
//! Pattern: Table of rows - one row per promise of `Duplex::set_read_bound` and `set_write_bound`.

#![cfg(unix)]

use std::io::{ErrorKind, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use fs_core_os::Link;
use fs_os_unix_peer::local_link;

fn pair() -> (Link, UnixStream) {
    let (mine, theirs) = UnixStream::pair().expect("socket pair");
    (local_link(mine), theirs)
}

fn ended_by_bound(kind: ErrorKind) -> bool {
    matches!(kind, ErrorKind::WouldBlock | ErrorKind::TimedOut)
}

/// B-1: a peer that stays silent ends a read near the bound, not never.
#[test]
fn b1_a_silent_peer_ends_a_read_at_the_bound() {
    let (mut link, _peer) = pair();
    link.set_read_bound(Some(Duration::from_millis(150)))
        .unwrap();
    let began = Instant::now();
    let error = link.read(&mut [0_u8; 1]).unwrap_err();
    assert!(ended_by_bound(error.kind()), "{error:?}");
    assert!(began.elapsed() >= Duration::from_millis(100));
    assert!(began.elapsed() < Duration::from_secs(5));
}

/// B-2: a lifted bound blocks again: the read waits past the old bound and gets the byte the peer sends later.
#[test]
fn b2_a_lifted_read_bound_blocks_again() {
    let (mut link, mut peer) = pair();
    link.set_read_bound(Some(Duration::from_millis(50)))
        .unwrap();
    link.set_read_bound(None).unwrap();
    let sender = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(400));
        peer.write_all(&[7]).unwrap();
        peer
    });
    let mut byte = [0_u8; 1];
    link.read_exact(&mut byte).expect("the read waited");
    assert_eq!(byte, [7]);
    drop(sender.join().unwrap());
}

/// B-3: a zero bound is refused for a read and for a write (the system refuses it; it would mean "no bound" nowhere).
#[test]
fn b3_a_zero_bound_is_refused() {
    let (mut link, _peer) = pair();
    let read = link.set_read_bound(Some(Duration::ZERO)).unwrap_err();
    let write = link.set_write_bound(Some(Duration::ZERO)).unwrap_err();
    assert_eq!(read.kind(), ErrorKind::InvalidInput);
    assert_eq!(write.kind(), ErrorKind::InvalidInput);
}

/// B-4: a write to a peer that never reads ends at the bound once the buffers are full; after the bound is lifted the same write waits for
/// the peer and goes through when the peer reads.
#[test]
fn b4_a_write_ends_at_its_bound_and_a_lifted_bound_waits() {
    let (mut link, mut peer) = pair();
    link.set_write_bound(Some(Duration::from_millis(150)))
        .unwrap();
    let chunk = vec![0_u8; 64 * 1024];
    let began = Instant::now();
    let mut sent = 0_usize;
    let error = loop {
        match link.write(&chunk) {
            Ok(count) => sent += count,
            Err(error) => break error,
        }
        assert!(sent < 256 * 1024 * 1024, "the buffers never filled");
    };
    assert!(ended_by_bound(error.kind()), "{error:?}");
    assert!(began.elapsed() < Duration::from_secs(10));
    link.set_write_bound(None).unwrap();
    let reader = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(400));
        let mut drained = 0_usize;
        let mut buffer = vec![0_u8; 64 * 1024];
        while drained < sent {
            let count = peer.read(&mut buffer).unwrap();
            if count == 0 {
                break;
            }
            drained += count;
        }
        drained
    });
    link.write_all(&chunk)
        .expect("the write waited for the peer");
    drop(link);
    assert!(reader.join().unwrap() >= sent);
}
