use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use crate::error::{ErrorCode, LoomiError, LoomiResult};
use crate::models::DISK_SAFETY_MARGIN_BYTES;

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Sanitizes a single path segment for cross-platform safety, neutralizing Windows reserved
/// device names (`CON`, `NUL`, `COM1`..`9`, `LPT1`..`9`), forbidden characters, and trailing dots/spaces.
pub fn sanitize_filename_segment(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let is_bad =
            ch.is_control() || matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*');
        cleaned.push(if is_bad { '_' } else { ch });
    }
    let trimmed = cleaned.trim().trim_end_matches(['.', ' ']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return "unnamed".to_string();
    }
    // Check the stem before the first dot, stripping trailing dots/spaces because Windows
    // treats `"CON .txt"` identically to the reserved `CON` device name.
    let stem = trimmed
        .split('.')
        .next()
        .unwrap_or(trimmed)
        .trim_end_matches(['.', ' ']);
    let is_reserved = WINDOWS_RESERVED_NAMES
        .iter()
        .any(|reserved| stem.eq_ignore_ascii_case(reserved));
    if is_reserved {
        if let Some((_, rest)) = trimmed.split_once('.') {
            format!("_{stem}.{rest}")
        } else {
            format!("_{stem}")
        }
    } else {
        trimmed.to_string()
    }
}

/// Validates and sanitizes an untrusted relative path (from HTTP `Content-Disposition`,
/// share listings, or `.torrent` manifests), blocking traversal (`..`), absolute roots,
/// Windows drive prefixes, and reserved device names.
pub fn sanitize_relative_path(raw: &str) -> LoomiResult<PathBuf> {
    let normalized = raw.replace('\\', "/");
    let trimmed = normalized.trim();
    if trimmed.is_empty() {
        return Err(LoomiError::new(
            ErrorCode::SaveDirUnwritableOrInvalid,
            "relative file path must not be empty",
        ));
    }
    // Reject absolute POSIX paths, UNC prefixes, or Windows drive-letter paths like `C:...`.
    let bytes = trimmed.as_bytes();
    let has_win_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    if trimmed.starts_with('/') || has_win_drive {
        return Err(LoomiError::new(
            ErrorCode::SaveDirUnwritableOrInvalid,
            "absolute path rejected in untrusted filename",
        ));
    }

    let mut out = PathBuf::new();
    for part in trimmed.split('/') {
        let part_trimmed = part.trim();
        if part_trimmed.is_empty() || part_trimmed == "." {
            continue;
        }
        // Reject `..` even when padded with trailing whitespace or dots (e.g. `"sub/.. /x"`).
        if part_trimmed == ".." || part_trimmed.trim_end_matches(' ') == ".." {
            return Err(LoomiError::new(
                ErrorCode::SaveDirUnwritableOrInvalid,
                "path traversal component '..' rejected",
            ));
        }
        let safe_part = sanitize_filename_segment(part_trimmed);
        out.push(safe_part);
    }

    if out.as_os_str().is_empty() {
        return Err(LoomiError::new(
            ErrorCode::SaveDirUnwritableOrInvalid,
            "relative path resolved to empty filename",
        ));
    }

    // Secondary check through std::path::Component for defense in depth.
    for comp in out.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(LoomiError::new(
                ErrorCode::SaveDirUnwritableOrInvalid,
                "unsafe path component rejected",
            ));
        }
    }
    Ok(out)
}

/// Ensures `target` resolves strictly inside `base_dir` (rejecting symlink and dangling-symlink escapes).
pub fn ensure_path_within(base_dir: &Path, target: &Path) -> LoomiResult<()> {
    let canon_base = std::fs::canonicalize(base_dir).map_err(|err| {
        LoomiError::new(
            ErrorCode::SaveDirUnwritableOrInvalid,
            format!("save_dir is invalid or inaccessible: {err}"),
        )
    })?;

    // Reject parent-dir traversal even when target components do not yet exist.
    let relative = if target.is_absolute() {
        target.strip_prefix(base_dir).map_err(|_| {
            LoomiError::new(
                ErrorCode::SaveDirUnwritableOrInvalid,
                "target path escapes save_dir boundary",
            )
        })?
    } else {
        target
    };
    let mut cur = base_dir.to_path_buf();
    for comp in relative.components() {
        match comp {
            Component::CurDir => continue,
            Component::Normal(seg) => {
                cur.push(seg);
                // Use symlink_metadata so dangling symlinks are detected instead of skipped as non-existent.
                if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                    if meta.file_type().is_symlink() {
                        return Err(LoomiError::new(
                            ErrorCode::SaveDirUnwritableOrInvalid,
                            "symlink component rejected inside save_dir",
                        ));
                    }
                    let canon_cur = std::fs::canonicalize(&cur).map_err(|err| {
                        LoomiError::new(
                            ErrorCode::SaveDirUnwritableOrInvalid,
                            format!("cannot resolve target path: {err}"),
                        )
                    })?;
                    if !canon_cur.starts_with(&canon_base) {
                        return Err(LoomiError::new(
                            ErrorCode::SaveDirUnwritableOrInvalid,
                            "target path escapes save_dir boundary",
                        ));
                    }
                }
            }
            _ => {
                return Err(LoomiError::new(
                    ErrorCode::SaveDirUnwritableOrInvalid,
                    "unsafe path component rejected inside save_dir",
                ));
            }
        }
    }
    Ok(())
}

/// Verifies `save_dir` exists and accepts creating files.
pub fn ensure_writable_save_dir(dir: &Path) -> LoomiResult<()> {
    std::fs::create_dir_all(dir).map_err(|err| {
        LoomiError::new(
            ErrorCode::SaveDirUnwritableOrInvalid,
            format!("save_dir cannot be created: {err}"),
        )
    })?;
    let probe = dir.join(format!(".loomi-probe-{}", uuid::Uuid::new_v4()));
    match OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(f) => {
            drop(f);
            let _ = std::fs::remove_file(&probe);
            Ok(())
        }
        Err(err) => Err(LoomiError::new(
            ErrorCode::SaveDirUnwritableOrInvalid,
            format!("save_dir is not writable: {err}"),
        )),
    }
}

/// Returns a non-colliding file path by appending ` (n)` before the extension if `candidate` exists.
pub fn ensure_unique_target_path(candidate: &Path) -> PathBuf {
    if !candidate.exists() {
        return candidate.to_path_buf();
    }
    let parent = candidate.parent().unwrap_or_else(|| Path::new("."));
    let stem = candidate
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let ext = candidate
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();

    for idx in 1u64..u64::MAX {
        let next = parent.join(format!("{stem} ({idx}){ext}"));
        if !next.exists() {
            return next;
        }
    }
    parent.join(format!("{stem}-{}{ext}", uuid::Uuid::new_v4()))
}

/// Atomically writes `data` via same-directory `.tmp` + `sync_all()` + rename replacement.
/// Never truncates the destination file on partial write or disk-full error.
pub fn atomic_write_file(dest: &Path, data: &[u8]) -> LoomiResult<()> {
    let parent = dest.parent().ok_or_else(|| {
        LoomiError::new(
            ErrorCode::SaveDirUnwritableOrInvalid,
            "destination path has no parent directory",
        )
    })?;
    std::fs::create_dir_all(parent).map_err(|err| {
        LoomiError::new(
            ErrorCode::SaveDirUnwritableOrInvalid,
            format!("cannot create parent dir: {err}"),
        )
    })?;
    let file_name = dest
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", uuid::Uuid::new_v4()));

    let write_res = (|| -> std::io::Result<()> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(map_write_io_error(err));
    }

    if let Err(err) = replace_file_atomic(&tmp_path, dest) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(map_write_io_error(err));
    }
    Ok(())
}

pub(crate) fn replace_file_atomic(tmp_path: &Path, dest: &Path) -> std::io::Result<()> {
    match std::fs::rename(tmp_path, dest) {
        Ok(()) => Ok(()),
        Err(err) => {
            #[cfg(windows)]
            {
                if dest.symlink_metadata().is_ok_and(|m| !m.is_dir()) {
                    let backup = dest.with_extension("loomi-bak");
                    let _ = std::fs::remove_file(&backup);
                    std::fs::rename(dest, &backup)?;
                    match std::fs::rename(tmp_path, dest) {
                        Ok(()) => {
                            let _ = std::fs::remove_file(&backup);
                            Ok(())
                        }
                        Err(e2) => {
                            let _ = std::fs::rename(&backup, dest);
                            Err(e2)
                        }
                    }
                } else {
                    Err(err)
                }
            }
            #[cfg(not(windows))]
            {
                Err(err)
            }
        }
    }
}

fn map_write_io_error(err: std::io::Error) -> LoomiError {
    // Windows ERROR_DISK_FULL (112) / ERROR_HANDLE_DISK_FULL (39) or Unix ENOSPC (28).
    let raw = err.raw_os_error();
    if matches!(raw, Some(112 | 39)) || err.kind() == std::io::ErrorKind::StorageFull {
        LoomiError::new(ErrorCode::DiskSpaceLow, format!("disk full: {err}"))
    } else {
        LoomiError::new(
            ErrorCode::SaveDirUnwritableOrInvalid,
            format!("atomic write failed: {err}"),
        )
    }
}

/// Checks whether `dir` has at least `estimated_bytes + 100 MiB` free using `fs4::available_space`.
pub fn check_disk_space_available(dir: &Path, estimated_bytes: u64) -> LoomiResult<u64> {
    let required = estimated_bytes.saturating_add(DISK_SAFETY_MARGIN_BYTES);
    let mut probe = dir.to_path_buf();
    while !probe.exists() {
        if !probe.pop() {
            break;
        }
    }
    let available = fs4::available_space(&probe).map_err(|err| {
        LoomiError::new(
            ErrorCode::SaveDirUnwritableOrInvalid,
            format!("failed to query disk space: {err}"),
        )
    })?;
    if available < required {
        return Err(LoomiError::new(
            ErrorCode::DiskSpaceLow,
            format!("insufficient disk space: available={available}B, required={required}B"),
        )
        .with_detail("availableBytes", serde_json::json!(available))
        .with_detail("requiredBytes", serde_json::json!(required)));
    }
    Ok(available)
}
