#![no_main]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use libfuzzer_sys::fuzz_target;

/// Global counting allocator: asserts one UI IPC frame-decode pass stays
/// inside the protocol v3 and UI IPC caps (the worst case decoder path
/// allocates well under 1 MiB).
struct CountingAlloc;

static ALLOCATED: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATED.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCATED.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if new_size > layout.size() {
            ALLOCATED.fetch_add(new_size - layout.size(), Ordering::Relaxed);
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

/// Upper bound on bytes allocated by one arbitrary-input decode pass. This is
/// deliberately generous headroom over the protocol and UI IPC caps while
/// still failing loudly on any attacker-controlled up-front allocation.
const MAX_DECODE_ALLOCATION: usize = 2 * 1024 * 1024;

fuzz_target!(|data: &[u8]| {
    ALLOCATED.store(0, Ordering::Relaxed);
    let mut server = indigo_core::ui_ipc::UiServer::new(
        std::io::Cursor::new(data.to_vec()),
        Vec::<u8>::new(),
    );
    let _ = server.accept_peer();
    let _ = server.poll_command();
    assert!(ALLOCATED.load(Ordering::Relaxed) <= MAX_DECODE_ALLOCATION);
});
