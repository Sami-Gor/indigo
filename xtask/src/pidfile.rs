//! Strict pidfile parsing for xtask process teardown/start checks.
//!
//! A pidfile is untrusted input: it must be a regular (non-symlink) file
//! containing a single decimal process id greater than 1, with optional
//! trailing CR/LF line endings. Anything else is rejected with a typed error
//! before any value can reach `kill`.

use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const MAX_PIDFILE_BYTES: usize = 64;

#[cfg(any(target_os = "macos", target_os = "ios"))]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(target_os = "linux")]
const O_NOFOLLOW: i32 = 0o400000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PidFileError {
    Missing,
    Symlink,
    NotRegularFile,
    Io(io::ErrorKind),
    TooLong,
    Empty,
    WhitespaceOnly,
    Negative,
    NonNumeric,
    TrailingGarbage,
    NotPositive,
    Overflow,
}

impl PidFileError {
    pub fn as_str(&self) -> &'static str {
        match self {
            PidFileError::Missing => "pidfile_missing",
            PidFileError::Symlink => "pidfile_symlink",
            PidFileError::NotRegularFile => "pidfile_not_regular",
            PidFileError::Io(_) => "pidfile_read_failed",
            PidFileError::TooLong => "pidfile_too_long",
            PidFileError::Empty => "pidfile_empty",
            PidFileError::WhitespaceOnly => "pidfile_whitespace_only",
            PidFileError::Negative => "pidfile_negative",
            PidFileError::NonNumeric => "pidfile_non_numeric",
            PidFileError::TrailingGarbage => "pidfile_trailing_garbage",
            PidFileError::NotPositive => "pidfile_not_positive",
            PidFileError::Overflow => "pidfile_overflow",
        }
    }
}

fn open_pidfile(path: &Path) -> Result<fs::File, PidFileError> {
    match fs::symlink_metadata(path) {
        Ok(md) => {
            if md.file_type().is_symlink() {
                return Err(PidFileError::Symlink);
            }
            if !md.is_file() {
                return Err(PidFileError::NotRegularFile);
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(PidFileError::Missing),
        Err(e) => return Err(PidFileError::Io(e.kind())),
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "linux"))]
    opts.custom_flags(O_NOFOLLOW);
    let file = opts.open(path).map_err(|e| {
        // O_NOFOLLOW on a symlink race reports ELOOP; map by retrying the
        // metadata check so the typed symlink error is preserved.
        match fs::symlink_metadata(path) {
            Ok(md) if md.file_type().is_symlink() => PidFileError::Symlink,
            _ if e.kind() == io::ErrorKind::NotFound => PidFileError::Missing,
            _ => PidFileError::Io(e.kind()),
        }
    })?;
    let md = file.metadata().map_err(|e| PidFileError::Io(e.kind()))?;
    if !md.is_file() {
        return Err(PidFileError::NotRegularFile);
    }
    Ok(file)
}

/// Parse a pidfile payload strictly. Trailing CR/LF line endings are allowed;
/// all other whitespace, signs, garbage and values <= 1 are rejected.
pub fn parse_pidfile_bytes(raw: &[u8]) -> Result<i32, PidFileError> {
    if raw.is_empty() {
        return Err(PidFileError::Empty);
    }
    let mut end = raw.len();
    while end > 0 && matches!(raw[end - 1], b'\n' | b'\r') {
        end -= 1;
    }
    let core = &raw[..end];
    if core.is_empty() {
        return Err(PidFileError::WhitespaceOnly);
    }
    if core.iter().all(|b| b.is_ascii_whitespace()) {
        return Err(PidFileError::WhitespaceOnly);
    }
    if !core.is_ascii() {
        return Err(PidFileError::NonNumeric);
    }
    if core[0] == b'-' {
        if core.len() > 1 && core[1..].iter().all(|b| b.is_ascii_digit()) {
            return Err(PidFileError::Negative);
        }
        return Err(PidFileError::NonNumeric);
    }
    let digits = core.iter().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 {
        return Err(PidFileError::NonNumeric);
    }
    if digits != core.len() {
        return Err(PidFileError::TrailingGarbage);
    }
    let text = std::str::from_utf8(&core[..digits]).map_err(|_| PidFileError::NonNumeric)?;
    let pid: u64 = text.parse().map_err(|_| PidFileError::Overflow)?;
    if pid <= 1 {
        return Err(PidFileError::NotPositive);
    }
    if pid > i32::MAX as u64 {
        return Err(PidFileError::Overflow);
    }
    Ok(pid as i32)
}

/// Read and strictly parse a pidfile. Rejects symlinks, non-regular files,
/// oversized payloads and any malformed/non-positive pid.
pub fn read_pidfile(path: &Path) -> Result<i32, PidFileError> {
    let file = open_pidfile(path)?;
    let mut buf = Vec::new();
    file.take((MAX_PIDFILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| PidFileError::Io(e.kind()))?;
    if buf.len() > MAX_PIDFILE_BYTES {
        return Err(PidFileError::TooLong);
    }
    parse_pidfile_bytes(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_path(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "indigo-pidfile-{tag}-{}-{nanos}",
            std::process::id()
        ))
    }

    #[test]
    fn parser_rejects_zero_negative_garbage_empty_and_whitespace() {
        let cases: &[(&[u8], PidFileError)] = &[
            (b"", PidFileError::Empty),
            (b"0", PidFileError::NotPositive),
            (b"1", PidFileError::NotPositive),
            (b"0\n", PidFileError::NotPositive),
            (b"-1", PidFileError::Negative),
            (b"-1\n", PidFileError::Negative),
            (b"-42", PidFileError::Negative),
            (b"123abc", PidFileError::TrailingGarbage),
            (b"123 abc", PidFileError::TrailingGarbage),
            (b" 123", PidFileError::NonNumeric),
            (b"   ", PidFileError::WhitespaceOnly),
            (b" \n\t", PidFileError::WhitespaceOnly),
            (b"\n", PidFileError::WhitespaceOnly),
            (b"abc", PidFileError::NonNumeric),
            (b"+123", PidFileError::NonNumeric),
            (b"2147483648", PidFileError::Overflow),
        ];
        for (raw, err) in cases {
            assert_eq!(parse_pidfile_bytes(raw), Err(err.clone()), "raw={raw:?}");
        }
    }

    #[test]
    fn parser_accepts_positive_pid_above_one() {
        assert_eq!(parse_pidfile_bytes(b"2"), Ok(2));
        assert_eq!(parse_pidfile_bytes(b"123"), Ok(123));
        assert_eq!(parse_pidfile_bytes(b"123\n"), Ok(123));
        assert_eq!(parse_pidfile_bytes(b"123\r\n"), Ok(123));
        assert_eq!(parse_pidfile_bytes(b"2147483647\n"), Ok(i32::MAX));
    }

    #[test]
    fn read_pidfile_accepts_regular_and_rejects_symlinked_pidfile() {
        let base = unique_path("symlink");
        crate::fsutil::create_dir_all_700(&base).unwrap();
        let target = base.join("real.pid");
        fs::write(&target, b"4321\n").unwrap();
        assert_eq!(read_pidfile(&target), Ok(4321));

        let link = base.join("link.pid");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(read_pidfile(&link), Err(PidFileError::Symlink));
        assert_eq!(
            read_pidfile(&base.join("missing.pid")),
            Err(PidFileError::Missing)
        );
        assert_eq!(PidFileError::Symlink.as_str(), "pidfile_symlink");

        let dir = base.join("dir.pid");
        crate::fsutil::create_dir_700(&dir).unwrap();
        assert_eq!(read_pidfile(&dir), Err(PidFileError::NotRegularFile));

        let _ = fs::remove_dir_all(&base);
    }
}
