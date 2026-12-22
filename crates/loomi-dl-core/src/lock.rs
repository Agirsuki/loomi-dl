use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use crate::error::{ErrorCode, LoomiError, LoomiResult};

/// Exclusive process lock backed by `<data_dir>/engine.lock` using Rust std `File::try_lock`.
/// Released automatically when dropped. Read-only CLI commands never acquire this lock.
#[derive(Debug)]
pub struct DataDirLock {
    file: File,
    path: PathBuf,
}

impl DataDirLock {
    pub fn acquire(data_dir: &Path) -> LoomiResult<Self> {
        std::fs::create_dir_all(data_dir).map_err(|err| {
            LoomiError::new(
                ErrorCode::InvalidConfig,
                format!("cannot create data dir for lock: {err}"),
            )
        })?;
        let path = data_dir.join("engine.lock");
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .map_err(|err| {
                LoomiError::new(
                    ErrorCode::InvalidConfig,
                    format!("cannot open engine.lock: {err}"),
                )
            })?;

        match file.try_lock() {
            Ok(()) => {
                let _ = file.set_len(0);
                let _ = writeln!(file, "{}", std::process::id());
                let _ = file.sync_data();
                Ok(Self { file, path })
            }
            Err(std::fs::TryLockError::WouldBlock) => Err(LoomiError::new(
                ErrorCode::DataDirLocked,
                "data directory is already locked by another running loomi-dl process",
            )),
            Err(std::fs::TryLockError::Error(err)) if err.kind() == ErrorKind::WouldBlock => {
                Err(LoomiError::new(
                    ErrorCode::DataDirLocked,
                    "data directory is already locked by another running loomi-dl process",
                ))
            }
            Err(std::fs::TryLockError::Error(err)) => Err(LoomiError::new(
                ErrorCode::DataDirLocked,
                format!("failed to lock data directory: {err}"),
            )),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for DataDirLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}
