//! The secret random function: it fills, it differs per call, and it takes no source from anyone.
//!
//! Pattern: Table of rows - the function has one signature (a buffer), so there is nothing to inject.

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(target_env = "ohos")
))]
#[test]
fn two_fills_differ_and_are_not_zero() {
    let mut one = [0_u8; 32];
    let mut two = [0_u8; 32];
    fs_os_unix_peer::random(&mut one).expect("random");
    fs_os_unix_peer::random(&mut two).expect("random");
    assert_ne!(one, two);
    assert_ne!(one, [0_u8; 32]);
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(target_env = "ohos")
))]
#[test]
fn an_empty_buffer_is_filled_at_once() {
    fs_os_unix_peer::random(&mut []).expect("random");
}

#[cfg(not(all(
    any(target_os = "linux", target_os = "android"),
    not(target_env = "ohos")
)))]
#[test]
fn a_family_without_a_source_is_away() {
    let mut buffer = [0_u8; 4];
    let refusal = fs_os_unix_peer::random(&mut buffer).unwrap_err();
    assert_eq!(refusal.code(), "no-random-source");
}

/// There is no way to pass a source: the only item is the function and its type is `fn(&mut [u8])`.
#[test]
fn the_function_takes_only_a_buffer() {
    let only_a_buffer: fn(&mut [u8]) -> fs_os_contract::Answer<()> = fs_os_unix_peer::random;
    assert!(matches!(only_a_buffer(&mut []), Ok(()) | Err(_)));
}
