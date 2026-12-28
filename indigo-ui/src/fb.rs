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

use crate::render::{Frame, BAND_ROWS};

/// VioletOS BGRA8888 surface format reported by `SCREEN_IOC_INFO`.
pub const FORMAT_BGRA8888: u32 = 1;

/// Minimum framebuffer width accepted by the UI surface validation. Matches
/// the current 720x1600 target display (VioletOS QEMU fixture/handset
/// scanout); lower these when smaller panels are supported.
pub const MIN_FRAMEBUFFER_WIDTH: u32 = 720;
/// Minimum framebuffer height accepted by the UI surface validation. Matches
/// the current 720x1600 target display (VioletOS QEMU fixture/handset
/// scanout); lower these when smaller panels are supported.
pub const MIN_FRAMEBUFFER_HEIGHT: u32 = 1600;

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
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
            let rc =
                unsafe { libc::ioctl(file.as_raw_fd(), SCREEN_IOC_INFO as _, raw.as_mut_ptr()) };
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
            validate_surface_info(&info)?;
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
            Ok(Screen {
                file,
                map: map as *mut u32,
                info,
            })
        }

        pub fn info(&self) -> SurfaceInfo {
            self.info
        }

        /// Copy the frame's rows `32..1600` into the mapped BGRA8888 surface
        /// (rows `0..32` are never written) and present that rectangle.
        pub fn present(&mut self, frame: &Frame) -> std::io::Result<()> {
            validate_surface_info(&self.info)?;
            let words = (self.info.buffer_bytes / 4) as usize;
            // SAFETY: `self.map` points at the `buffer_bytes` bytes mapped by
            // `open()`; `words * 4 <= buffer_bytes` and the mapping stays
            // alive for `&mut self`. `blit_visible` bounds every write by
            // `dst.len()` and never touches rows `0..BAND_ROWS`.
            let dst = unsafe { std::slice::from_raw_parts_mut(self.map, words) };
            let (w, h) = blit_visible(frame, &self.info, dst)?;
            // PresentRect { x, y, width, height, buffer_index, flags }
            let rect: [u32; 6] = [0, BAND_ROWS, w, h, 0, 0];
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
    use crate::render::{HEIGHT, WIDTH};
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
                format: FORMAT_BGRA8888,
                buffers: 2,
                buffer_bytes: WIDTH * HEIGHT * 4,
            }
        }

        pub fn present(&mut self, _frame: &Frame) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "no VioletOS display on host",
            ))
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
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no VioletOS events on host",
        ))
    }

    pub fn read_event(_file: &mut std::fs::File) -> io::Result<RawEvent> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no VioletOS events on host",
        ))
    }

    pub fn go_home() {}
}

pub use imp::{go_home, open_events, read_event, RawEvent, Screen, SurfaceInfo};

/// Validate the geometry reported by `SCREEN_IOC_INFO` before mapping or
/// presenting. Rejects formats other than BGRA8888, zero or unaligned strides,
/// strides narrower than one row, and buffers too small for `stride * height`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn validate_surface_info(info: &SurfaceInfo) -> std::io::Result<()> {
    let invalid = |msg: &'static str| std::io::Error::new(std::io::ErrorKind::InvalidData, msg);
    if info.format != FORMAT_BGRA8888 {
        return Err(invalid("unsupported VioletOS surface format"));
    }
    if info.width < MIN_FRAMEBUFFER_WIDTH || info.height < MIN_FRAMEBUFFER_HEIGHT {
        return Err(invalid("unexpected VioletOS surface geometry"));
    }
    if info.stride_bytes == 0 || !info.stride_bytes.is_multiple_of(4) {
        return Err(invalid("invalid VioletOS surface stride"));
    }
    let row_bytes = u64::from(info.width) * 4;
    if u64::from(info.stride_bytes) < row_bytes {
        return Err(invalid("VioletOS surface stride smaller than width"));
    }
    let needed = u64::from(info.stride_bytes) * u64::from(info.height);
    if needed > u64::from(info.buffer_bytes) {
        return Err(invalid("VioletOS surface buffer too small for geometry"));
    }
    Ok(())
}

/// Copy the frame's visible rows (`>= BAND_ROWS`) into `dst`, clamping writes to
/// the surface geometry, the destination length and the pixel array bounds.
/// Rows `0..BAND_ROWS` are never written. Returns the presentable
/// `(width, visible_height)`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn blit_visible(frame: &Frame, info: &SurfaceInfo, dst: &mut [u32]) -> std::io::Result<(u32, u32)> {
    validate_surface_info(info)?;
    let stride = (info.stride_bytes / 4) as usize;
    let buffer_words = (info.buffer_bytes / 4) as usize;
    let dst_words = dst.len().min(buffer_words);
    let frame_stride = frame.width as usize;
    let cols = (frame.width.min(info.width) as usize).min(stride);
    let rows = (frame.height.min(info.height) as usize).min(dst_words / stride);
    let band = BAND_ROWS as usize;
    let mut written_end = band.min(rows);
    if cols > 0 {
        for y in band..rows {
            let Some(src_start) = y.checked_mul(frame_stride) else {
                break;
            };
            let Some(dst_start) = y.checked_mul(stride) else {
                break;
            };
            let Some(src_end) = src_start.checked_add(cols) else {
                break;
            };
            let Some(dst_end) = dst_start.checked_add(cols) else {
                break;
            };
            if src_end > frame.pixels.len() || dst_end > dst_words {
                break;
            }
            dst[dst_start..dst_end].copy_from_slice(&frame.pixels[src_start..src_end]);
            written_end = y + 1;
        }
    }
    let visible = written_end.saturating_sub(band) as u32;
    Ok((cols as u32, visible))
}

/// Wait up to `timeout_ms` for the events descriptor to become readable.
/// Returns `true` when at least one event can be read (or the stream closed).
/// A signal interruption (EINTR) is treated as a timeout, not an error.
#[cfg(target_os = "linux")]
pub fn wait_readable(file: &std::fs::File, timeout_ms: i32) -> std::io::Result<bool> {
    use std::os::fd::AsRawFd;
    let mut pfd = libc::pollfd {
        fd: file.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render::{HEIGHT, WIDTH};

    fn valid_info() -> SurfaceInfo {
        SurfaceInfo {
            width: WIDTH,
            height: HEIGHT,
            stride_bytes: WIDTH * 4,
            format: FORMAT_BGRA8888,
            buffers: 2,
            buffer_bytes: WIDTH * HEIGHT * 4,
        }
    }

    fn patterned_frame() -> Frame {
        let mut frame = Frame::new();
        for y in 0..HEIGHT {
            for x in 0..WIDTH {
                frame.pixels[(y * WIDTH + x) as usize] = (y << 16) | x | 1;
            }
        }
        frame
    }

    #[test]
    fn surface_validation_rejects_bad_geometry() {
        let valid = valid_info();
        assert!(validate_surface_info(&valid).is_ok());

        let mut bad = valid;
        bad.format = 0;
        assert!(validate_surface_info(&bad).is_err());
        bad.format = 2;
        assert!(validate_surface_info(&bad).is_err());

        let mut bad = valid;
        bad.stride_bytes = 0;
        assert!(validate_surface_info(&bad).is_err());

        let mut bad = valid;
        bad.stride_bytes = (WIDTH - 1) * 4;
        assert!(validate_surface_info(&bad).is_err());

        let mut bad = valid;
        bad.stride_bytes = WIDTH * 4 + 2;
        assert!(validate_surface_info(&bad).is_err());

        let mut bad = valid;
        bad.stride_bytes = WIDTH * 4 + 4;
        bad.buffer_bytes = (bad.stride_bytes * HEIGHT) - 4;
        assert!(validate_surface_info(&bad).is_err());

        let mut bad = valid;
        bad.width = WIDTH - 1;
        assert!(validate_surface_info(&bad).is_err());
    }

    #[test]
    fn surface_validation_uses_named_minimum_framebuffer_constants() {
        assert_eq!(MIN_FRAMEBUFFER_WIDTH, 720);
        assert_eq!(MIN_FRAMEBUFFER_HEIGHT, 1600);
        assert_eq!(
            (WIDTH, HEIGHT),
            (MIN_FRAMEBUFFER_WIDTH, MIN_FRAMEBUFFER_HEIGHT)
        );

        let mut info = valid_info();
        assert!(validate_surface_info(&info).is_ok());

        info.width = MIN_FRAMEBUFFER_WIDTH - 1;
        assert!(validate_surface_info(&info).is_err());
        info = valid_info();
        info.height = MIN_FRAMEBUFFER_HEIGHT - 1;
        assert!(validate_surface_info(&info).is_err());

        // Larger panels than the minimum are accepted when geometry is valid.
        let width = MIN_FRAMEBUFFER_WIDTH + 8;
        let height = MIN_FRAMEBUFFER_HEIGHT + 16;
        let larger = SurfaceInfo {
            width,
            height,
            stride_bytes: width * 4,
            format: FORMAT_BGRA8888,
            buffers: 2,
            buffer_bytes: width * height * 4,
        };
        assert!(validate_surface_info(&larger).is_ok());
    }

    #[test]
    fn blit_visible_skips_system_band_and_presents_valid_rows() {
        let info = valid_info();
        let frame = patterned_frame();
        let mut dst = vec![0xDEAD_BEEF; (WIDTH * HEIGHT) as usize];
        let (w, h) = blit_visible(&frame, &info, &mut dst).unwrap();
        assert_eq!((w, h), (WIDTH, HEIGHT - BAND_ROWS));
        let stride = (info.stride_bytes / 4) as usize;
        assert!(dst[..(BAND_ROWS as usize) * stride]
            .iter()
            .all(|&p| p == 0xDEAD_BEEF));
        for y in [BAND_ROWS as usize, 100, (HEIGHT - 1) as usize] {
            for x in [0usize, 1, (WIDTH - 1) as usize] {
                assert_eq!(dst[y * stride + x], frame.pixels[y * (WIDTH as usize) + x]);
            }
        }
    }

    #[test]
    fn blit_visible_clamps_to_mapped_length_and_never_writes_band() {
        let info = valid_info();
        let frame = patterned_frame();
        let stride = (info.stride_bytes / 4) as usize;
        let mut dst = vec![0xDEAD_BEEF; stride * 40];
        let (w, h) = blit_visible(&frame, &info, &mut dst).unwrap();
        assert_eq!((w, h), (WIDTH, 8));
        assert!(dst[..stride * 32].iter().all(|&p| p == 0xDEAD_BEEF));
        assert_eq!(dst[stride * 32], frame.pixels[32 * (WIDTH as usize)]);
        let last_dst = stride * 39 + (WIDTH as usize) - 1;
        let last_src = 39 * (WIDTH as usize) + (WIDTH as usize) - 1;
        assert_eq!(dst[last_dst], frame.pixels[last_src]);
    }

    #[test]
    fn blit_visible_rejects_invalid_geometry_without_writing() {
        let frame = patterned_frame();
        let mut info = valid_info();
        info.stride_bytes = 0;
        let mut dst = vec![0xDEAD_BEEF; 64];
        assert!(blit_visible(&frame, &info, &mut dst).is_err());
        assert!(dst.iter().all(|&p| p == 0xDEAD_BEEF));
    }

    #[test]
    fn blit_visible_handles_short_frames_without_underflow() {
        let info = valid_info();
        let frame = Frame {
            width: WIDTH,
            height: 16,
            pixels: vec![1u32; (WIDTH * 16) as usize],
        };
        let mut dst = vec![0xDEAD_BEEF; (WIDTH * HEIGHT) as usize];
        let (w, h) = blit_visible(&frame, &info, &mut dst).unwrap();
        assert_eq!((w, h), (WIDTH, 0));
        assert!(dst.iter().all(|&p| p == 0xDEAD_BEEF));
    }
}
