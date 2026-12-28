//! The boot id and the boot-time counter of this machine.
//!
//! Pattern: Contract test - the port `TicksSource` as the OS part answers it.

#![cfg(any(target_os = "linux", target_os = "android"))]

use fs_os_unix_peer::BootClock;
use fs_core_time::TicksSource as _;

#[test]
fn the_boot_id_is_a_checked_name_and_stays_the_same() {
    let (first, _) = BootClock.read().expect("a boot id");
    let (second, _) = BootClock.read().expect("a boot id");
    assert_eq!(first, second);
}

#[test]
fn the_ticks_never_go_back() {
    let (_, a) = BootClock.read().expect("ticks");
    let (_, b) = BootClock.read().expect("ticks");
    assert!(b >= a);
    assert!(a.elapsed().as_nanos() > 0);
}
