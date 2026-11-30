//! Library target of the `flowspec-ebpf` crate: a `no_std`,
//! allocation-free crate whose XDP and TC programs are built from `main.rs`.
//!
//! The lib target exists only so the crate has a Rust library to link; the
//! FS-FIB map layout these programs share with userspace comes from
//! `flowspec_common::fib` and must not drift from it.

#![no_std]

// This file only enables the library target; the eBPF programs live in
// `src/main.rs`.
#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
