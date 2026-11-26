#![no_std]

// This file only enables the library target; the eBPF programs live in
// `src/main.rs`.
#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
