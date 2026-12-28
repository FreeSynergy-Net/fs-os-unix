//! The privilege part of the Linux node: ONE command through polkit's `pkexec`, whose program is fixed to the install helper.
//!
//! Pattern: Strategy (the prompt of the family Linux) + Specification (the program of the command must be the helper). The line is
//! built from constants and one typed value: `pkexec` by its absolute path, the helper by its absolute path, the 64 hex digits of the
//! plan. No free argument exists (`ElevatedCommand` has none), so no option, path or text of a caller can reach `pkexec` or the helper.
//! Nothing here starts anything and nothing reads the environment.

use std::ffi::OsString;

use crate::linux_node::{INSTALL_HELPER, LinuxNode};
use fs_os_contract::{Answer, Refusal, RefusedReason};
use fs_os_contract::{ElevatedCommand, PrivilegePart};

/// The prompt tool, by its absolute path (a constant of this node, never from data).
pub(crate) const PKEXEC: &str = "/usr/bin/pkexec";

impl PrivilegePart for LinuxNode {
    fn can_ask(&self) -> Answer<()> {
        Ok(())
    }

    fn argv_for(&self, command: &ElevatedCommand) -> Answer<Vec<OsString>> {
        if command.program().path() != std::path::Path::new(INSTALL_HELPER) {
            return Err(Refusal::Refused(RefusedReason::NotTrusted));
        }
        Ok(vec![
            OsString::from(PKEXEC),
            OsString::from(INSTALL_HELPER),
            OsString::from(command.plan().to_hex()),
        ])
    }
}
