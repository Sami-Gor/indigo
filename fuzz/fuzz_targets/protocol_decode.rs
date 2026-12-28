#![no_main]

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::Cursor;
use std::sync::atomic::{AtomicUsize, Ordering};

use libfuzzer_sys::fuzz_target;

/// Global counting allocator: asserts each decoder call stays inside the
/// protocol v3 caps (reassembly is capped by max_body_len, frames by
/// MAX_FRAME_PAYLOAD; the worst case decoder path allocates well under 1 MiB).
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
/// deliberately generous headroom over the protocol caps while still failing
/// loudly on any attacker-controlled up-front allocation.
const MAX_DECODE_ALLOCATION: usize = 2 * 1024 * 1024;

fn decode_core(data: &[u8]) {
    ALLOCATED.store(0, Ordering::Relaxed);
    let mut cursor = Cursor::new(data);
    let mut reasm = indigo_core::protocol::Reassembler::new();
    let _ = indigo_core::protocol::read_message(&mut cursor, &mut reasm);
    let used = ALLOCATED.load(Ordering::Relaxed);
    assert!(
        used <= MAX_DECODE_ALLOCATION,
        "indigo-core decoder allocated {used} bytes (cap {MAX_DECODE_ALLOCATION})"
    );
    let _ = indigo_core::protocol::read_frame(&mut Cursor::new(data));
    if data.len() >= indigo_core::protocol::HEADER_LEN {
        let mut hdr = [0u8; indigo_core::protocol::HEADER_LEN];
        hdr.copy_from_slice(&data[..indigo_core::protocol::HEADER_LEN]);
        let _ = indigo_core::protocol::FrameHeader::parse(&hdr);
    }
    let _ = indigo_core::protocol::validate_message(0x22, data);
}

fn decode_net(data: &[u8]) {
    ALLOCATED.store(0, Ordering::Relaxed);
    let mut cursor = Cursor::new(data);
    let mut reasm = indigo_net::protocol::Reassembler::new();
    let _ = indigo_net::protocol::read_message(&mut cursor, &mut reasm);
    let used = ALLOCATED.load(Ordering::Relaxed);
    assert!(
        used <= MAX_DECODE_ALLOCATION,
        "indigo-net decoder allocated {used} bytes (cap {MAX_DECODE_ALLOCATION})"
    );
    let _ = indigo_net::protocol::read_frame(&mut Cursor::new(data));
    if data.len() >= indigo_net::protocol::HEADER_LEN {
        let mut hdr = [0u8; indigo_net::protocol::HEADER_LEN];
        hdr.copy_from_slice(&data[..indigo_net::protocol::HEADER_LEN]);
        let _ = indigo_net::protocol::FrameHeader::parse(&hdr);
    }
    let _ = indigo_net::protocol::validate_message(0x22, data);
}

fuzz_target!(|data: &[u8]| {
    decode_core(data);
    decode_net(data);
});
