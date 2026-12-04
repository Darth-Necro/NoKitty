//! C-5 evidence, `NoKitty` side: `Secret<T>` overwrites its contents when dropped.
//!
//! The drop is run in place on a `ManuallyDrop` slot so the storage stays allocated and can be inspected without
//! reading freed memory. Only inline (non-heap) secret types are covered here: dropping a heap-backed value also frees
//! its buffer, which cannot be read back soundly. This says nothing about key material that OpenSSL or liboqs hold
//! internally (see `docs/development/PROVIDER_CRATES.md`, limitations).
#![allow(
    unsafe_code,
    clippy::undocumented_unsafe_blocks,
    clippy::unwrap_used,
    clippy::expect_used
)]

use nokitty_core::provider::Secret;
use std::mem::ManuallyDrop;

fn bytes_of<T>(slot: &ManuallyDrop<T>) -> Vec<u8> {
    let p = std::ptr::from_ref(slot).cast::<u8>();
    (0..size_of::<T>())
        .map(|i| unsafe { p.add(i).read_volatile() })
        .collect()
}

#[test]
fn shared_secret_sized_value_is_zero_after_drop() {
    let mut slot = ManuallyDrop::new(Secret::new([0xA5u8; 32]));
    assert!(
        bytes_of(&slot).contains(&0xA5),
        "precondition: secret present"
    );
    unsafe { ManuallyDrop::drop(&mut slot) };
    assert!(
        bytes_of(&slot).iter().all(|&b| b == 0),
        "secret bytes remained after drop"
    );
}

#[test]
fn seed_sized_value_is_zero_after_drop() {
    let mut slot = ManuallyDrop::new(Secret::new([0x5Au8; 64]));
    assert!(
        bytes_of(&slot).contains(&0x5A),
        "precondition: secret present"
    );
    unsafe { ManuallyDrop::drop(&mut slot) };
    assert!(bytes_of(&slot).iter().all(|&b| b == 0));
}
