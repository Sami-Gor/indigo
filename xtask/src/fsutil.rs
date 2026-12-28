//! Directory creation/permission helpers for xtask-owned paths.

use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;

/// Set an xtask-owned directory to exactly mode 0o700.
pub(crate) fn set_mode_700(path: &Path) -> io::Result<()> {
    fs::set_permissions(path, Permissions::from_mode(0o700))
}

/// Create a new directory with mode 0o700 (subject to the process umask,
/// which can only restrict it further).
pub(crate) fn create_dir_700(path: &Path) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(path)
}

/// Enforce mode 0o700 on an existing owned directory, rejecting symlinks and
/// non-directories.
pub(crate) fn ensure_dir_700(path: &Path) -> io::Result<()> {
    let md = fs::symlink_metadata(path)?;
    if md.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing symlinked directory",
        ));
    }
    if !md.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "not a directory",
        ));
    }
    set_mode_700(path)
}

/// Create `path` and any missing parents with explicit mode 0o700, and
/// enforce 0o700 on `path` when it already exists as a directory.
pub(crate) fn create_dir_all_700(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            create_dir_all_700(parent)?;
        }
    }
    match create_dir_700(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => ensure_dir_700(path),
        Err(e) => Err(e),
    }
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
            "indigo-fsutil-{tag}-{}-{nanos}",
            std::process::id()
        ))
    }

    fn mode_of(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn create_dir_all_700_creates_private_dirs_and_repairs_existing() {
        let base = unique_path("all");
        let nested = base.join("a").join("b");
        create_dir_all_700(&nested).unwrap();
        assert_eq!(mode_of(&nested), 0o700);
        assert_eq!(mode_of(&base.join("a")), 0o700);
        assert_eq!(mode_of(&base), 0o700);

        fs::set_permissions(&nested, Permissions::from_mode(0o755)).unwrap();
        assert_eq!(mode_of(&nested), 0o755);
        create_dir_all_700(&nested).unwrap();
        assert_eq!(mode_of(&nested), 0o700);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn ensure_dir_700_rejects_symlink_and_regular_file() {
        let base = unique_path("ensure");
        create_dir_all_700(&base).unwrap();
        let target = base.join("target");
        create_dir_700(&target).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(ensure_dir_700(&link).is_err());

        let file = base.join("file");
        fs::write(&file, b"x").unwrap();
        assert!(ensure_dir_700(&file).is_err());

        let _ = fs::remove_dir_all(&base);
    }
}
