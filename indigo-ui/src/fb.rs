//! Real VioletOS AArch64 framebuffer / event backend.
//!
//! Uses the open-app ABI directly (`/dev/violet/screen`, `/dev/violet/events`,
//! `/dev/violet/sys`) exactly as VioletOS's own apps do:
//!   1. open `/dev/violet/screen` read/write (private 720x1600 double buffer);
//!   2. `ioctl(fd, SCREEN_IOC_INFO = 0x5601, [u32; 6])`;
//!   3. `mmap` the BGRA8888 surface;
//!   4. draw rows >= 32 only, then `write` a 24-byte `PresentRect`
//!      `(x, y, width, height, buffer_index, flags)` in little-endian `u32`s.
//!
//! Events are fixed 24-byte records: `timestamp_us u64, kind u16, code u16,
//! x i32, y i32, value i32`.
//!
//! Unsafe FFI is confined to this module; every other module keeps safe Rust.
#![allow(unsafe_code)]

use crate::render::{Frame, HEIGHT, WIDTH};

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use crate::render::BAND_ROWS;
    use std::fs::{File, OpenOptions};
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;

    pub const DEV_SCREEN: &str = "/dev/violet/screen";
    pub const DEV_EVENTS: &str = "/dev/violet/events";
    pub const DEV_SYS: &str = "/dev/violet/sys";
    pub const SCREEN_IOC_INFO: u32 = 0x5601;

    #[derive(Debug, Clone, Copy, Default)]
    pub struct SurfaceInfo {
        pub width: u32,
        pub height: u32,
        pub stride_bytes: u32,
        pub format: u32,
        pub buffers: u32,
        pub buffer_bytes: u32,
    }

    /// The mapped app surface. `present` copies only rows `>= 32` and presents
    /// only the rectangle below the Violet System band.
    pub struct Screen {
        file: File,
        map: *mut u32,
        info: SurfaceInfo,
    }

    // The mapping belongs to this single-process UI; no threads share it.
    unsafe impl Send for Screen {}

    impl Screen {
        pub fn open() -> std::io::Result<Screen> {
            let file = OpenOptions::new().read(true).write(true).open(DEV_SCREEN)?;
            let mut raw = [0u32; 6];
            let rc = unsafe {
                libc::ioctl(file.as_raw_fd(), SCREEN_IOC_INFO as _, raw.as_mut_ptr())
            };
            if rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
            let info = SurfaceInfo {
                width: raw[0],
                height: raw[1],
                stride_bytes: raw[2],
                format: raw[3],
                buffers: raw[4],
                buffer_bytes: raw[5],
            };
            if info.width < WIDTH || info.height < HEIGHT || info.buffer_bytes == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "unexpected VioletOS surface geometry",
                ));
            }
            let len = info.buffer_bytes as usize;
            let map = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    file.as_raw_fd(),
                    0,
                )
            };
            if map == libc::MAP_FAILED {
                return Err(std::io::Error::last_os_error());
            }
            Ok(Screen { file, map: map as *mut u32, info })
        }

        pub fn info(&self) -> SurfaceInfo {
            self.info
        }

        /// Copy the frame's rows `32..1600` into the mapped BGRA8888 surface
        /// (rows `0..32` are never written) and present that rectangle.
        pub fn present(&mut self, frame: &Frame) -> std::io::Result<()> {
            let w = frame.width.min(self.info.width) as usize;
            let h = frame.height.min(self.info.height) as usize;
            let stride = (self.info.stride_bytes / 4) as usize;
            for y in (BAND_ROWS as usize)..h {
                let src = &frame.pixels[y * w..y * w + w];
                for (x, &px) in src.iter().enumerate() {
                    unsafe {
                        *self.map.add(y * stride + x) = px;
                    }
                }
            }
            // PresentRect { x, y, width, height, buffer_index, flags }
            let rect: [u32; 6] = [0, BAND_ROWS, w as u32, (h as u32) - BAND_ROWS, 0, 0];
            let mut bytes = [0u8; 24];
            for (i, word) in rect.iter().enumerate() {
                bytes[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
            }
            self.file.write_all(&bytes)
        }
    }

    impl Drop for Screen {
        fn drop(&mut self) {
            unsafe {
                libc::munmap(self.map as *mut _, self.info.buffer_bytes as usize);
            }
        }
    }

    /// One 24-byte `/dev/violet/events` record.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct RawEvent {
        pub t_us: u64,
        pub kind: u16,
        pub code: u16,
        pub x: i32,
        pub y: i32,
        pub value: i32,
    }

    impl RawEvent {
        pub fn parse(raw: &[u8; 24]) -> RawEvent {
            RawEvent {
                t_us: u64::from_le_bytes(raw[0..8].try_into().unwrap_or([0; 8])),
                kind: u16::from_le_bytes([raw[8], raw[9]]),
                code: u16::from_le_bytes([raw[10], raw[11]]),
                x: i32::from_le_bytes(raw[12..16].try_into().unwrap_or([0; 4])),
                y: i32::from_le_bytes(raw[16..20].try_into().unwrap_or([0; 4])),
                value: i32::from_le_bytes(raw[20..24].try_into().unwrap_or([0; 4])),
            }
        }
    }

    pub fn open_events() -> std::io::Result<File> {
        File::open(DEV_EVENTS)
    }

    pub fn read_event(file: &mut File) -> std::io::Result<RawEvent> {
        let mut raw = [0u8; 24];
        file.read_exact(&mut raw)?;
        Ok(RawEvent::parse(&raw))
    }

    /// Ask VioletOS to return to Home (`home` in `/dev/violet/sys`).
    pub fn go_home() {
        if let Ok(mut f) = OpenOptions::new().write(true).open(DEV_SYS) {
            let _ = f.write_all(b"home\n");
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;
    use std::io;

    #[derive(Debug, Clone, Copy, Default)]
    pub struct SurfaceInfo {
        pub width: u32,
        pub height: u32,
        pub stride_bytes: u32,
        pub format: u32,
        pub buffers: u32,
        pub buffer_bytes: u32,
    }

    /// Host stub: `/dev/violet/screen` exists only on VioletOS (Linux target).
    pub struct Screen;

    impl Screen {
        pub fn open() -> io::Result<Screen> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "VioletOS framebuffer is only available on the aarch64 Linux target",
            ))
        }

        pub fn info(&self) -> SurfaceInfo {
            SurfaceInfo {
                width: WIDTH,
                height: HEIGHT,
                stride_bytes: WIDTH * 4,
                format: 1,
                buffers: 2,
                buffer_bytes: WIDTH * HEIGHT * 4,
            }
        }

        pub fn present(&mut self, _frame: &Frame) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "no VioletOS display on host"))
        }
    }

    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct RawEvent {
        pub t_us: u64,
        pub kind: u16,
        pub code: u16,
        pub x: i32,
        pub y: i32,
        pub value: i32,
    }

    pub fn open_events() -> io::Result<std::fs::File> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "no VioletOS events on host"))
    }

    pub fn read_event(_file: &mut std::fs::File) -> io::Result<RawEvent> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "no VioletOS events on host"))
    }

    pub fn go_home() {}
}

pub use imp::{go_home, open_events, read_event, RawEvent, Screen, SurfaceInfo};

/// Wait up to `timeout_ms` for the events descriptor to become readable.
/// Returns `true` when at least one event can be read (or the stream closed).
/// A signal interruption (EINTR) is treated as a timeout, not an error.
#[cfg(target_os = "linux")]
pub fn wait_readable(file: &std::fs::File, timeout_ms: i32) -> std::io::Result<bool> {
    use std::os::fd::AsRawFd;
    let mut pfd = libc::pollfd { fd: file.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(err);
    }
    Ok(rc > 0 && (pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0)
}

/// Host stub for [`wait_readable`]: no VioletOS event device on the host.
#[cfg(not(target_os = "linux"))]
pub fn wait_readable(_file: &std::fs::File, _timeout_ms: i32) -> std::io::Result<bool> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "VioletOS events are only available on the aarch64 Linux target",
    ))
}
