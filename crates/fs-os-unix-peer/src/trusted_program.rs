//! A trusted program: the ONE mint where a tool of the system becomes trusted before it is run as root.
//!
//! Pattern: Specification as functions - the closed list is DATA of the caller (exact paths) and it is the GATE: keep it to the few
//! package tools. The deny of launchers is a second net, never complete (an editor, a pager, `tar`, `git`, `rsync` or a sandbox tool can
//! run commands too) and no reason to list more. The refusals are CODE and hold even when the data lists the tool: a shell, interpreter or launcher is refused by name and again by identity (a renamed or hard-linked
//! `sh` is the same file). Only a floor of the system makes a program (root owns the whole way, no sticky exception, anchors cut to
//! the compiled system set): there is no option for a program owned by the person. The mint keeps the OPEN handle it judged.
//! LIMIT (named): a program started by PATH (`sudo`, `rpm` by name) is looked up again by the system; where the family has
//! `fexecve`/`execveat` the process that holds the handle executes it (never a child: `proc_path` is for this process only), otherwise
//! [`TrustedProgram::recheck`] judges the path again right before the start and compares device and inode: a window stays and
//! it is not hidden.

#[cfg(test)]
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use crate::trusted_path::{Floor, Target, TrustedFacts, TrustedPathRefusal, check_trusted_path};

/// Names that are never run as root, whatever the caller lists: shells, interpreters and launchers that turn one prompt into any
/// command.
const LAUNCHERS: &[&str] = &[
    "sh",
    "bash",
    "dash",
    "zsh",
    "ksh",
    "csh",
    "tcsh",
    "fish",
    "ash",
    "env",
    "perl",
    "ruby",
    "node",
    "lua",
    "busybox",
    "sudo",
    "su",
    "doas",
    "pkexec",
    "nice",
    "nohup",
    "timeout",
    "xargs",
    "setsid",
    "chroot",
    "unshare",
    "nsenter",
    "flock",
    "awk",
    "gawk",
    "find",
    "tclsh",
    "wish",
    "expect",
    "runuser",
    "setpriv",
    "capsh",
    "stdbuf",
    "ionice",
    "taskset",
    "chrt",
    "script",
    "watch",
    "make",
    "pwsh",
    "systemd-run",
    "run0",
    "strace",
    "gdb",
];

/// Interpreter families: every name that STARTS with one of these words is a launcher (`perl5.36`, `python3.12`, `php8.2`).
const LAUNCHER_PREFIXES: &[&str] = &["perl", "ruby", "lua", "node", "php", "python"];

/// The folders searched for launchers by identity.
const LAUNCHER_FOLDERS: &[&str] = &["/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin"];

/// Why a program is not trusted.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum ProgramRefusal {
    /// The floor is not a floor of the system (a program run as root is never owned by the person).
    NotASystemFloor,
    /// A shell, interpreter or launcher, by name or by identity (even when listed).
    Launcher,
    /// Not on the closed list of the caller.
    NotListed,
    /// The path is not trusted, see the inner refusal.
    Path(TrustedPathRefusal),
    /// The file is no longer the one that was judged (device or inode differ).
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "only the test-side recheck builds it; the node compares itself"
        )
    )]
    Changed,
}

/// A tool of the system that may be run as root: its path, its judged handle, its device and inode.
#[derive(Debug)]
pub struct TrustedProgram {
    path: PathBuf,
    facts: TrustedFacts,
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "read only by the test-side recheck")
    )]
    floor: Floor,
}

fn is_launcher_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_none_or(|name| {
            LAUNCHER_PREFIXES.iter().any(|p| name.starts_with(p)) || LAUNCHERS.contains(&name)
        })
}

fn is_launcher_file(device: u64, inode: u64) -> bool {
    LAUNCHERS.iter().chain(&["python3", "python"]).any(|name| {
        LAUNCHER_FOLDERS.iter().any(|folder| {
            std::fs::metadata(Path::new(folder).join(name))
                .is_ok_and(|m| m.dev() == device && m.ino() == inode)
        })
    })
}

/// Trusts the tool `path` of the system: `floor` must be a floor of the system (see [`Floor::system`]), `listed` is the closed list
/// of exact paths that may run as root. A tool that is not listed is refused however harmless its name.
///
/// # Errors
/// [`ProgramRefusal`]: not a system floor, a launcher (by name, or by identity after the walk), not listed, or the path is not
/// trusted for a regular file under the floor.
pub fn trust_system_tool(
    path: &Path,
    floor: &Floor,
    listed: &[PathBuf],
) -> Result<TrustedProgram, ProgramRefusal> {
    if !floor.is_system() {
        return Err(ProgramRefusal::NotASystemFloor);
    }
    if is_launcher_name(path) {
        return Err(ProgramRefusal::Launcher);
    }
    if !listed.iter().any(|entry| entry == path) {
        return Err(ProgramRefusal::NotListed);
    }
    let facts =
        check_trusted_path(path, floor, Target::RegularFile).map_err(ProgramRefusal::Path)?;
    if is_launcher_file(facts.device(), facts.inode()) {
        return Err(ProgramRefusal::Launcher);
    }
    Ok(TrustedProgram {
        path: path.to_path_buf(),
        facts,
        floor: floor.clone(),
    })
}

impl TrustedProgram {
    /// The judged handle, taken out.
    pub(crate) fn into_handle(self) -> std::os::fd::OwnedFd {
        self.facts.into_handle()
    }

    /// The path the program was judged at.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The device of the judged file.
    #[must_use]
    pub fn device(&self) -> u64 {
        self.facts.device()
    }

    /// The inode of the judged file.
    #[must_use]
    pub fn inode(&self) -> u64 {
        self.facts.inode()
    }

    #[cfg(test)]
    /// The path of the kept handle (`/proc/self/fd/<n>`), on Linux and Android, for a call that stays in THIS process (open or read
    /// the judged file). It names a file in the table of this process only: handed to another program (`sudo`, a child) it names that
    /// program's own table, or nothing. A start through a child keeps [`path`](Self::path) plus [`recheck`](Self::recheck), with the
    /// window named in the module doc. `None` on a system without it.
    #[must_use]
    pub fn proc_path(&self) -> Option<PathBuf> {
        cfg!(any(target_os = "linux", target_os = "android"))
            .then(|| PathBuf::from(format!("/proc/self/fd/{}", self.facts.handle().as_raw_fd())))
    }

    #[cfg(test)]
    /// Judges the path again, from the root, right before a start that goes by path, and compares device and inode with the judged
    /// file (the window of a start by path stays and is named in the module doc).
    ///
    /// # Errors
    /// [`ProgramRefusal::Path`] when the path is no longer trusted, [`ProgramRefusal::Changed`] when it is another file now.
    pub fn recheck(&self) -> Result<(), ProgramRefusal> {
        let now = check_trusted_path(&self.path, &self.floor, Target::RegularFile)
            .map_err(ProgramRefusal::Path)?;
        if now.device() == self.device() && now.inode() == self.inode() {
            Ok(())
        } else {
            Err(ProgramRefusal::Changed)
        }
    }
}
