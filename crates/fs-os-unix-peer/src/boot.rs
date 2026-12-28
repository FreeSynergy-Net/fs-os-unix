//! The boot id and the boot-time counter: the OS part of the port `TicksSource`.
//!
//! Pattern: Strategy - one implementation per family. Linux and Android: the boot id from `/proc/sys/kernel/random/boot_id`
//! (trimmed, checked by `BootId`) and the ticks from `CLOCK_BOOTTIME`, which counts suspend (never `Instant`, never
//! `CLOCK_MONOTONIC`, never wall time). Both come from one consistent look: boot id, ticks, boot id again, and `None`
//! when the two ids differ. Any other family answers `None`, and every caller fails closed (a card).

use fs_core_time::{BootId, Ticks, TicksSource};

/// The boot-time counter of this machine.
#[derive(Clone, Copy, Debug, Default)]
pub struct BootClock;

impl TicksSource for BootClock {
    /// Linux and Android: the boot id, then the ticks, then the boot id again; the answer is `None` when the two ids
    /// differ (a reboot happened between the looks), so the id and the ticks always belong to one boot.
    fn read(&self) -> Option<(BootId, Ticks)> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let before = read_boot_id()?;
            let at = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
            let secs = u64::try_from(at.tv_sec).ok()?;
            let nanos = u32::try_from(at.tv_nsec).ok()?;
            let ticks = Ticks::since_boot(std::time::Duration::new(secs, nanos));
            let after = read_boot_id()?;
            (before == after).then_some((before, ticks))
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            None
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_boot_id() -> Option<BootId> {
    let text = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    BootId::parse(text.trim()).ok()
}
