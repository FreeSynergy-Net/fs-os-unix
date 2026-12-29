//! `fs-os-unix-peer`: the Unix and Linux family of the operating-system contract, each fact read once and carried as a value.
//!
//! Pattern: Facade over the OS - one small function per fact, the answer a value of `fs-core-os` or a coded refusal, never a raw string.
//! The boot id and the boot-time counter (`BootClock`), the facts of the peer on a Unix socket, the same-user rule and the check of a private
//! folder, the trusted path and program, the process image, the distro. Every part that works on a file or a folder judges it through an
//! open handle (the no-follow rule), never by its path twice. A family that has no such fact answers "none" or a refusal, and every caller
//! then fails closed. The nodes implement the parts of `fs-core-os` (the family implements, the contract only declares); `this_node` picks
//! ONE node by the TARGET of the build, never by an environment variable, a setting or a flag. No wire code, no clock of wall time here.

#![deny(missing_docs)]
#![warn(clippy::pedantic)]

mod boot;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod distro;
#[cfg(unix)]
mod key_sweep;
#[cfg(unix)]
mod link_unix;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux_node;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux_privilege;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod listen_unix;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod module_folder;
mod nodes;
#[cfg(unix)]
mod output_folder;
#[cfg(unix)]
mod passed_file;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod peer;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod peer_process;
mod platform;
#[cfg(unix)]
mod private_dir;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod process_image;
mod random;
mod service_data;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod service_group;
mod service_render;
mod service_spec;
mod service_unit;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod service_write;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod trusted_floor;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod trusted_open;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod trusted_path;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod trusted_program;
#[cfg(unix)]
mod unix_node;

pub use boot::BootClock;
#[cfg(unix)]
pub use nodes::local_link;
pub use nodes::this_node;
pub use platform::{PlatformWords, TripleRow, WordsError};
pub use random::random;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use service_group::ServiceGroup;
pub use service_render::{RenderError, Rendered, render_config, render_plain};
pub use service_spec::{ServiceSpec, ServiceSpecError, is_plain_name, is_plain_path};
pub use service_unit::{UnitError, UnitFacts, sysusers_text, unit_text};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use service_write::{FILE_MAX, FileMode, WriteError, write_config, write_service_file};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use trusted_floor::FloorRefusal as ServiceFloorRefusal;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use trusted_path::TrustedPathRefusal as ServiceFolderRefusal;

#[cfg(all(test, unix))]
use fs_core_os::*;
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
use {
    module_folder::{ModuleFolderRefusal, check_module_folder},
    trusted_floor::{Floor, FloorRefusal},
    trusted_open::{open_in_folder, reopen_for_read},
    trusted_path::{Target, TrustedPathRefusal, check_trusted_path},
    trusted_program::{ProgramRefusal, trust_system_tool},
};
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod test_distro;
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod test_linux_node;
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod test_module_folder;
#[cfg(test)]
mod test_platform;
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod test_root_state;
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod test_service_write;
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod test_trusted_path;
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod test_trusted_program;
