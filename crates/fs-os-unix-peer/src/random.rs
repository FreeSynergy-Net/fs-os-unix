//! Secret random bytes: a function of this crate, never a part and never a parameter.
//!
//! Pattern: Sealed by position - the body is chosen INSIDE this crate by target; nothing is passed in, there is no trait to
//! implement and no constructor that takes a byte source, so no caller, test or profile can weaken it. A family without a source
//! answers `Away(NoRandomSource)` and the caller refuses. Keys, nonces, tokens and connection ids come only from here.

use fs_os_contract::Answer;

/// Fills `buffer` with random bytes from the system's secure source.
///
/// # Errors
/// `Away(NoRandomSource)` where this family has none yet; `Refused(Unlookable)` when the system gave no bytes.
pub fn random(buffer: &mut [u8]) -> Answer<()> {
    body::fill(buffer)
}

/// The Linux kernel (not the harmony build, which has `target_env = "ohos"` and opts in later): `rustix::rand::getrandom` exists
/// on the Linux kernel only.
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(target_env = "ohos")
))]
mod body {
    use fs_os_contract::{Answer, Refusal, RefusedReason};

    pub(super) fn fill(buffer: &mut [u8]) -> Answer<()> {
        let mut filled = 0;
        while filled < buffer.len() {
            let written = rustix::rand::getrandom(
                &mut buffer[filled..],
                rustix::rand::GetRandomFlags::empty(),
            )
            .map_err(|_| Refusal::Refused(RefusedReason::Unlookable))?;
            if written == 0 {
                return Err(Refusal::Refused(RefusedReason::Unlookable));
            }
            filled += written;
        }
        Ok(())
    }
}

/// Every other family is away until its node brings its own source (apple: `getentropy`, bsd: `getrandom`, web: `crypto`, windows,
/// harmony): the imports sit inside this module, so each family's build sees exactly the names its body uses.
#[cfg(not(all(
    any(target_os = "linux", target_os = "android"),
    not(target_env = "ohos")
)))]
mod body {
    use fs_os_contract::{Answer, AwayReason, away};

    pub(super) fn fill(_buffer: &mut [u8]) -> Answer<()> {
        away(AwayReason::NoRandomSource)
    }
}
