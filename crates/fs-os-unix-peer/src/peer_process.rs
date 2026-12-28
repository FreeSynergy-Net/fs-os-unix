//! The process handle (pidfd) of the peer of a stream, bound to the facts that were read once.
//!
//! Pattern: Verify after bind - the kernel's own `SO_PEERPIDFD` (Linux 6.5) has no safe wrapper in `rustix` yet (card: upstream issue), so
//! the handle is made by `pidfd_open` of the process id of the facts and then PROVED to be the same process: after the open, the start
//! time of that process id is read again and must equal the start time of the facts, and the handle must not have ended. A reused
//! process id has another start time; a process that ended after the open makes its handle readable. A handle that cannot be proved is
//! REFUSED, never guessed. Honest limit: the start time has the resolution of a clock tick (10 ms); the kernel's own pidfd of the peer
//! replaces this proof when `rustix` has it.

use std::os::fd::OwnedFd;
use std::path::Path;

use fs_os_contract::PeerFacts;
use rustix::process::{Pid, PidfdFlags};

use crate::peer::{PeerError, process_start, ticks_per_second};
use crate::process_image::has_ended;

/// The pidfd of the process the facts name, proved to be that very process.
///
/// # Errors
/// [`PeerError::Gone`] when the process ended or its process id now belongs to another process; [`PeerError::Unlookable`] when no
/// handle could be made or the start could not be read.
pub fn peer_process(peer: &PeerFacts) -> Result<OwnedFd, PeerError> {
    let raw = i32::try_from(peer.pid).map_err(|_| PeerError::NoProcessId)?;
    let pid = Pid::from_raw(raw).ok_or(PeerError::NoProcessId)?;
    let pidfd = rustix::process::pidfd_open(pid, PidfdFlags::empty()).map_err(|error| {
        if error == rustix::io::Errno::SRCH {
            PeerError::Gone
        } else {
            PeerError::Unlookable
        }
    })?;
    let started = process_start(Path::new("/proc"), peer.pid, ticks_per_second())?;
    // the start is read AFTER the open and the handle is looked at AFTER the read: both must still say "the same process"
    if started != peer.started || has_ended(&pidfd) {
        return Err(PeerError::Gone);
    }
    Ok(pidfd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer::peer_facts;
    use crate::process_image::process_image;
    use std::os::unix::net::UnixStream;

    fn own_facts() -> PeerFacts {
        let (one, _two) = UnixStream::pair().expect("pair");
        peer_facts(&one).expect("facts")
    }

    #[test]
    fn the_handle_of_the_peer_names_the_program_it_runs() {
        let facts = own_facts();
        let handle = peer_process(&facts).expect("handle");
        let image = process_image(&handle).expect("image");
        let own = std::env::current_exe().expect("exe");
        assert_eq!(image.path, own.canonicalize().expect("canonical"));
    }

    #[test]
    fn facts_with_another_start_are_refused_as_a_reused_process_id() {
        let mut facts = own_facts();
        facts.started = fs_core_time::Ticks::since_boot(std::time::Duration::from_secs(1));
        assert!(matches!(peer_process(&facts), Err(PeerError::Gone)));
    }

    #[test]
    fn an_ended_process_gets_no_handle() {
        let mut child = std::process::Command::new("/usr/bin/true")
            .spawn()
            .expect("child");
        let pid = child.id();
        let started = process_start(Path::new("/proc"), pid, ticks_per_second()).expect("start");
        child.wait().expect("wait");
        let facts = PeerFacts {
            uid: 0,
            pid,
            started,
        };
        assert!(matches!(
            peer_process(&facts),
            Err(PeerError::Gone | PeerError::Unlookable)
        ));
    }
}
