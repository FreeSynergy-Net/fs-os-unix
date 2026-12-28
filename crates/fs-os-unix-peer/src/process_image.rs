//! The program image of a process, asked through its pidfd.
//!
//! Pattern: Facade over `/proc` - the question is asked of a PIDFD, so the answer is about THAT process: the pid is read from the
//! pidfd, the image is looked at (`/proc/<pid>/exe`: the resolved path and the device and inode of the file), and the pidfd is asked
//! once more whether the process is still the same one (a pidfd becomes readable when its process has ended). The caller keeps the
//! pidfd, signals through it, and compares the device and inode with the file it opened itself: this part gives a plain value and
//! decides nothing.

use std::io::Read as _;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;

use rustix::event::{PollFd, PollFlags};

/// What program a process runs: where the file is and which file it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessImage {
    /// The resolved path of the program file (what `/proc/<pid>/exe` points to).
    pub path: PathBuf,
    /// The device of that file.
    pub device: u64,
    /// The inode of that file.
    pub inode: u64,
}

/// Why the image of a process could not be told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProcessImageError {
    /// The process has ended (or ended while it was looked at).
    Gone,
    /// The process cannot be looked at: no pid in this namespace, no readable `/proc` entry, no file behind the image.
    Unlookable,
}

impl std::fmt::Display for ProcessImageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Gone => "the process has ended",
            Self::Unlookable => "the process cannot be looked at",
        })
    }
}

impl std::error::Error for ProcessImageError {}

/// The program image of the process behind `pidfd`.
///
/// # Errors
/// [`ProcessImageError`]: the process is gone, or cannot be looked at.
pub fn process_image(pidfd: &impl AsFd) -> Result<ProcessImage, ProcessImageError> {
    // an ended process (a zombie too) has no image to tell
    if has_ended(pidfd) {
        return Err(ProcessImageError::Gone);
    }
    let pid = pid_of(pidfd)?;
    let exe = format!("/proc/{pid}/exe");
    let path = std::fs::read_link(&exe).map_err(|_| ProcessImageError::Unlookable)?;
    let meta = std::fs::File::open(&exe)
        .and_then(|file| file.metadata())
        .map_err(|_| ProcessImageError::Unlookable)?;
    // the process must still be the one the pidfd names after the look: a pidfd is readable once its process has ended
    if has_ended(pidfd) {
        return Err(ProcessImageError::Gone);
    }
    Ok(ProcessImage {
        path,
        device: meta.dev(),
        inode: meta.ino(),
    })
}

/// The pid of a pidfd, from `/proc/self/fdinfo/<fd>` (`Pid:`; `-1` when the process is in another pid namespace, `0` when it is gone).
fn pid_of(pidfd: &impl AsFd) -> Result<u32, ProcessImageError> {
    use std::os::fd::AsRawFd as _;
    let mut text = String::new();
    std::fs::File::open(format!("/proc/self/fdinfo/{}", pidfd.as_fd().as_raw_fd()))
        .and_then(|mut f| f.read_to_string(&mut text))
        .map_err(|_| ProcessImageError::Unlookable)?;
    let pid: i64 = text
        .lines()
        .find_map(|line| line.strip_prefix("Pid:"))
        .and_then(|rest| rest.trim().parse().ok())
        .ok_or(ProcessImageError::Unlookable)?;
    match pid {
        0 => Err(ProcessImageError::Gone),
        p if p > 0 => u32::try_from(p).map_err(|_| ProcessImageError::Unlookable),
        _ => Err(ProcessImageError::Unlookable),
    }
}

pub(crate) fn has_ended(pidfd: &impl AsFd) -> bool {
    let mut fds = [PollFd::new(pidfd, PollFlags::IN)];
    matches!(rustix::event::poll(&mut fds, Some(&rustix::time::Timespec { tv_sec: 0, tv_nsec: 0 })), Ok(n) if n > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::process::{Pid, PidfdFlags};

    fn pidfd_of(child: &std::process::Child) -> std::os::fd::OwnedFd {
        let pid = Pid::from_raw(i32::try_from(child.id()).expect("pid")).expect("nonzero");
        rustix::process::pidfd_open(pid, PidfdFlags::empty()).expect("pidfd")
    }

    #[test]
    fn a_running_child_tells_the_file_it_runs() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("sleep");
        let fd = pidfd_of(&child);
        let image = process_image(&fd).expect("image");
        let file = std::fs::metadata(&image.path).expect("the image file");
        assert_eq!((image.device, image.inode), (file.dev(), file.ino()));
        assert!(image.path.is_absolute());
        child.kill().expect("kill");
        child.wait().expect("wait");
    }

    #[test]
    fn the_image_of_this_process_is_the_test_binary() {
        let fd = rustix::process::pidfd_open(rustix::process::getpid(), PidfdFlags::empty())
            .expect("pidfd");
        let image = process_image(&fd).expect("image");
        let me = std::env::current_exe().expect("exe");
        assert_eq!(std::fs::canonicalize(me).expect("canonical"), image.path);
    }

    #[test]
    fn an_ended_process_is_gone_and_never_answers_with_a_stale_image() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("sleep");
        let fd = pidfd_of(&child);
        child.kill().expect("kill");
        child.wait().expect("wait");
        assert_eq!(process_image(&fd), Err(ProcessImageError::Gone));
    }

    #[test]
    fn a_process_that_ended_but_is_not_reaped_yet_is_gone_too() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("sleep");
        let fd = pidfd_of(&child);
        rustix::process::pidfd_send_signal(&fd, rustix::process::Signal::KILL).expect("kill");
        // wait until the pidfd says it has ended, without reaping it
        while !has_ended(&fd) {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(process_image(&fd), Err(ProcessImageError::Gone));
        child.wait().expect("wait");
    }
}
