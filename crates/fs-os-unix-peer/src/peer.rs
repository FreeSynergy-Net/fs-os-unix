//! The facts of the peer on a Unix socket, read ONCE, and the same-user rule.
//!
//! Pattern: Facade over `SO_PEERCRED` and `/proc` - the kernel says the user id and the process id of the peer when it
//! connected; the start time of that process (boot ticks, from `/proc/<pid>/stat`) makes a reused process id not match.
//! The connector reads these once per connection and carries the value; nothing else reads the socket again. A peer that is
//! gone, that cannot be looked at, or that the kernel does not name is REFUSED, never guessed.

use std::io;
use std::os::fd::AsFd;
use std::path::Path;
use std::time::Duration;

use fs_core_time::Ticks;
use fs_os_contract::PeerFacts;

/// Why the facts of a peer could not be read.
#[derive(Debug)]
#[non_exhaustive]
pub enum PeerError {
    /// The system gave no credentials for the socket.
    NoCredentials(io::Error),
    /// The kernel does not name the process of the peer (a process id of another namespace, or none).
    NoProcessId,
    /// The process of the peer is gone.
    Gone,
    /// The process cannot be looked at (no readable `/proc` entry, or one that does not say its start).
    Unlookable,
}

impl std::fmt::Display for PeerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoCredentials(e) => write!(f, "the system gave no credentials of the peer: {e}"),
            Self::NoProcessId => f.write_str("the kernel does not name the process of the peer"),
            Self::Gone => f.write_str("the process of the peer is gone"),
            Self::Unlookable => f.write_str("the process of the peer cannot be looked at"),
        }
    }
}

impl std::error::Error for PeerError {}

/// The facts of the peer of `socket`: user id and process id from `SO_PEERCRED` (read once), the start of that process from
/// `/proc`.
///
/// # Errors
/// [`PeerError`]: no credentials, no process id, the process is gone, or it cannot be looked at.
pub fn peer_facts(socket: &impl AsFd) -> Result<PeerFacts, PeerError> {
    let cred = rustix::net::sockopt::socket_peercred(socket)
        .map_err(|e| PeerError::NoCredentials(io::Error::from(e)))?;
    let pid = cred.pid.as_raw_nonzero().get();
    let pid = u32::try_from(pid).map_err(|_| PeerError::NoProcessId)?;
    let started = process_start(Path::new("/proc"), pid, ticks_per_second())?;
    Ok(PeerFacts {
        uid: cred.uid.as_raw(),
        pid,
        started,
    })
}

/// Whether the peer runs as the user this process runs as (the effective user id). A peer of another user is not "me".
#[must_use]
pub fn same_user(peer: &PeerFacts) -> bool {
    same_user_as(peer, rustix::process::geteuid().as_raw())
}

fn same_user_as(peer: &PeerFacts, me: u32) -> bool {
    peer.uid == me
}

pub(crate) fn ticks_per_second() -> u64 {
    rustix::param::clock_ticks_per_second().max(1)
}

/// The start of process `pid` in boot ticks, read from `<proc>/<pid>/stat` (field 22, in clock ticks).
pub(crate) fn process_start(proc: &Path, pid: u32, hz: u64) -> Result<Ticks, PeerError> {
    let text = match std::fs::read_to_string(proc.join(pid.to_string()).join("stat")) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(PeerError::Gone),
        Err(_) => return Err(PeerError::Unlookable),
    };
    start_from_stat(&text, hz).ok_or(PeerError::Unlookable)
}

/// Field 22 of a `stat` line. The name (field 2) sits in parentheses and may hold spaces and parentheses itself, so the fields
/// are counted after the LAST closing parenthesis (field 3 is the first one there).
fn start_from_stat(text: &str, hz: u64) -> Option<Ticks> {
    let after = &text[text.rfind(')')? + 1..];
    let start: u64 = after.split_whitespace().nth(19)?.parse().ok()?;
    let nanos = u128::from(start) * 1_000_000_000 / u128::from(hz);
    let secs = u64::try_from(nanos / 1_000_000_000).ok()?;
    let sub = u32::try_from(nanos % 1_000_000_000).ok()?;
    Some(Ticks::since_boot(Duration::new(secs, sub)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `stat` line: pid, name, state and then fields 4 to 21 and the start (field 22).
    fn stat_line(name: &str, start: u64) -> String {
        let mid: Vec<String> = (4..=21).map(|n| n.to_string()).collect();
        format!("4242 ({name}) S {} {start} 0 0\n", mid.join(" "))
    }

    #[test]
    fn the_start_is_field_22_in_clock_ticks() {
        let t = start_from_stat(&stat_line("sleep", 500), 100).expect("start");
        assert_eq!(t.elapsed(), Duration::from_secs(5));
    }

    #[test]
    fn a_name_with_spaces_and_parentheses_does_not_shift_the_fields() {
        let t = start_from_stat(&stat_line("a b) (c", 250), 100).expect("start");
        assert_eq!(t.elapsed(), Duration::from_millis(2500));
    }

    #[test]
    fn a_line_without_the_field_or_with_a_bad_number_says_nothing() {
        assert!(start_from_stat("4242 (x) S 1 2 3", 100).is_none());
        assert!(
            start_from_stat(&stat_line("x", 1).replace("19 20 21 1", "19 20 21 z"), 100).is_none()
        );
        assert!(start_from_stat("no parenthesis", 100).is_none());
    }

    #[test]
    fn a_gone_process_and_one_that_cannot_be_looked_at_are_refused() {
        let dir = tempfile::tempdir().expect("dir");
        // no entry: gone
        assert!(matches!(
            process_start(dir.path(), 77, 100),
            Err(PeerError::Gone)
        ));
        // an entry that says nothing useful: unlookable
        std::fs::create_dir(dir.path().join("78")).expect("dir");
        std::fs::write(dir.path().join("78").join("stat"), "garbage").expect("stat");
        assert!(matches!(
            process_start(dir.path(), 78, 100),
            Err(PeerError::Unlookable)
        ));
        // an entry that is a folder where the file should be: unlookable, never "gone"
        std::fs::create_dir_all(dir.path().join("79").join("stat")).expect("dir");
        assert!(matches!(
            process_start(dir.path(), 79, 100),
            Err(PeerError::Unlookable)
        ));
        // an entry with a good line gives the start
        std::fs::create_dir(dir.path().join("80")).expect("dir");
        std::fs::write(dir.path().join("80").join("stat"), stat_line("ok", 300)).expect("stat");
        let t = process_start(dir.path(), 80, 100).expect("start");
        assert_eq!(t.elapsed(), Duration::from_secs(3));
    }

    #[test]
    fn only_the_same_user_is_me() {
        let peer = PeerFacts {
            uid: 1000,
            pid: 1,
            started: Ticks::default(),
        };
        assert!(same_user_as(&peer, 1000));
        assert!(!same_user_as(&peer, 1001));
        assert!(!same_user_as(&peer, 0));
    }

    #[test]
    fn the_peer_of_a_socket_pair_is_this_process() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let facts = peer_facts(&a).expect("facts");
        assert_eq!(facts.pid, std::process::id());
        assert!(same_user(&facts));
        assert!(facts.started > Ticks::default());
    }
}
