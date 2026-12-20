//! The data folder (BACKEND §3): one filesystem, one process, paths resolved once.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use fs4::fs_std::FileExt;

#[derive(Debug, thiserror::Error)]
pub enum DataError {
    #[error("data folder {0} does not exist")]
    Missing(PathBuf),
    #[error("data folder {0} is not a folder")]
    NotADir(PathBuf),
    #[error("another {app} process is using {path}; stop it first")]
    Locked { app: String, path: PathBuf },
    #[error("{0} must be on the same filesystem as the data folder")]
    OtherFilesystem(PathBuf),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

/// A resolved, locked data folder. Dropping it releases the lock.
#[derive(Debug)]
pub struct DataDir {
    root: PathBuf,
    app: String,
    _lock: File,
}

impl DataDir {
    /// Resolve `path` once (absolute, symlinks followed), refuse it if it doesn't exist, take the
    /// `<app>.lock`, create the standard subfolders, and check they share one filesystem.
    /// Nothing is created when the folder is missing or locked.
    pub fn open(path: &Path, app: &str) -> Result<Self, DataError> {
        if !path.exists() {
            return Err(DataError::Missing(path.to_path_buf()));
        }
        let root = fs::canonicalize(path)?;
        if !root.is_dir() {
            return Err(DataError::NotADir(root));
        }
        let lock_path = root.join(format!("{app}.lock"));
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(&lock_path)?;
        if lock.try_lock_exclusive().is_err() {
            return Err(DataError::Locked { app: app.to_string(), path: root });
        }
        let dir = DataDir { root, app: app.to_string(), _lock: lock };
        for (sub, mode) in [("files", 0o700), ("staging", 0o700), ("backups", 0o700), ("secrets", 0o700), ("quarantine", 0o700)] {
            let p = dir.root.join(sub);
            if !p.exists() {
                fs::create_dir(&p)?;
            }
            fs::set_permissions(&p, fs::Permissions::from_mode(mode))?;
        }
        let dev = fs::metadata(&dir.root)?.dev();
        for sub in ["files", "staging", "backups", "secrets", "quarantine"] {
            let p = dir.root.join(sub);
            if fs::metadata(&p)?.dev() != dev {
                return Err(DataError::OtherFilesystem(p));
            }
        }
        Ok(dir)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
    pub fn app(&self) -> &str {
        &self.app
    }
    pub fn db_path(&self) -> PathBuf {
        self.root.join(format!("{}.db", self.app))
    }
    pub fn files(&self) -> PathBuf {
        self.root.join("files")
    }
    pub fn staging(&self) -> PathBuf {
        self.root.join("staging")
    }
    pub fn backups(&self) -> PathBuf {
        self.root.join("backups")
    }
    pub fn secrets(&self) -> PathBuf {
        self.root.join("secrets")
    }
}

/// Write `bytes` to `path` crash-safely: a temporary file in the same folder, fsync, rename, fsync
/// of the folder. `mode` is applied to the new file.
pub fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    let dir = path.parent().ok_or_else(|| std::io::Error::other("no parent folder"))?;
    let name = path.file_name().ok_or_else(|| std::io::Error::other("no file name"))?.to_string_lossy();
    let tmp = dir.join(format!(".{name}.tmp-{}", hex::encode(rand::random::<[u8; 6]>())));
    {
        let mut f = OpenOptions::new().create_new(true).write(true).mode(mode).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    fsync_dir(dir)
}

pub fn fsync_dir(dir: &Path) -> std::io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn missing_folder_is_refused_and_nothing_created() {
        let t = tempdir();
        let p = t.join("nope");
        assert!(matches!(DataDir::open(&p, "x"), Err(DataError::Missing(_))));
        assert!(!p.exists());
    }

    #[test]
    fn second_open_is_locked_out() {
        let t = tempdir();
        let a = DataDir::open(&t, "x").unwrap();
        assert!(matches!(DataDir::open(&t, "x"), Err(DataError::Locked { .. })));
        drop(a);
        DataDir::open(&t, "x").unwrap();
    }

    #[test]
    fn relative_and_absolute_resolve_alike() {
        let t = tempdir();
        let a = DataDir::open(&t, "x").unwrap();
        let root = a.root().to_path_buf();
        drop(a);
        // A differently spelled path to the same folder resolves to the same root.
        let other = t.join(".").join("..").join(t.file_name().unwrap());
        let b = DataDir::open(&other, "x").unwrap();
        assert_eq!(b.root(), root);
    }

    pub(crate) fn tempdir() -> PathBuf {
        let p = std::env::temp_dir().join(format!("hs-test-{}", hex::encode(rand::random::<[u8; 8]>())));
        fs::create_dir_all(&p).unwrap();
        p
    }
}
