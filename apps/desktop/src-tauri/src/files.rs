//! Reading an import and writing an export, at paths chosen in a dialog.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;

use sanctum_core::import::MAX_INPUT_BYTES;
use zeroize::Zeroizing;

/// The whole file, or `None` if it is larger than an import can be.
pub fn read(path: &Path) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let file = File::open(path)?;
    let size = usize::try_from(file.metadata()?.len()).unwrap_or(usize::MAX);
    if size > MAX_INPUT_BYTES {
        return Ok(None);
    }
    // Allocated once: growing would leave copies behind.
    let mut data = Zeroizing::new(Vec::with_capacity(size + 1));
    file.take(MAX_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut data)?;
    Ok((data.len() <= MAX_INPUT_BYTES).then_some(data))
}

/// Writes all of `data` or nothing: an older file at `path` stays whole until
/// the new one is safely on the disk.
pub fn write(path: &Path, data: &[u8]) -> io::Result<()> {
    let folder = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let mut file = tempfile::Builder::new()
        .prefix(".sanctum-")
        .tempfile_in(folder)?;
    file.write_all(data)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_write_keeps_the_old_file_and_leaves_no_other() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("backup.json");
        write(&path, b"old").unwrap();
        write(&path, b"new").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        // A folder in the way makes the last step fail.
        let blocked = folder.path().join("blocked");
        std::fs::create_dir(&blocked).unwrap();
        std::fs::write(blocked.join("x"), b"x").unwrap();
        assert!(write(&blocked, b"new").is_err());
        assert_eq!(std::fs::read_dir(folder.path()).unwrap().count(), 2);
    }

    #[test]
    fn a_file_too_large_is_not_read() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("big");
        let file = File::create(&path).unwrap();
        file.set_len(MAX_INPUT_BYTES as u64).unwrap();
        assert_eq!(read(&path).unwrap().unwrap().len(), MAX_INPUT_BYTES);
        file.set_len(MAX_INPUT_BYTES as u64 + 1).unwrap();
        assert!(read(&path).unwrap().is_none());
    }
}
