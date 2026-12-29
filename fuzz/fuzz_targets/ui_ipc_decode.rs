#![no_main]

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::Cursor;
use std::sync::atomic::{AtomicUsize, Ordering};

use libfuzzer_sys::fuzz_target;

/// Global counting allocator: asserts each decoder call stays inside the
/// UI IPC caps (the peer identity line is bounded to 128 bytes; the worst
/// case decoder path allocates well under 1 MiB).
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

/// Upper bound on bytes allocated by one arbitrary-input decode call. This is
/// deliberately generous headroom over the UI IPC caps while still failing
/// loudly on any attacker-controlled up-front allocation.
const MAX_DECODE_ALLOCATION: usize = 2 * 1024 * 1024;

fn decode(data: &[u8]) {
    ALLOCATED.store(0, Ordering::Relaxed);
    let mut cursor = Cursor::new(data);
    let _ = indigo_core::ui_ipc::read_peer_identity(&mut cursor);
    let used = ALLOCATED.load(Ordering::Relaxed);
    assert!(
        used <= MAX_DECODE_ALLOCATION,
        "indigo-core UI IPC decoder allocated {used} bytes (cap {MAX_DECODE_ALLOCATION})"
    );
}

fuzz_target!(|data: &[u8]| {
    decode(data);
});
