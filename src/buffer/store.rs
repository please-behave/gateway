//! Keeps the deliveries of one instance in its directory, so that they survive its end.
use std::{
    fs::{self, File, OpenOptions, TryLockError},
    io::{self, Write as _},
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};

const LOCK: &str = "lock";
const UNFINISHED: &str = "tmp";

pub(super) struct Store {
    directory: PathBuf,
    /// Held as long as the instance lives.
    _lock: File,
}

impl Store {
    pub(super) fn open(directory: &Path) -> Result<Self> {
        let failed = || "cannot use the directory in GATEWAY_BUFFER_DIRECTORY";
        fs::create_dir_all(directory).with_context(failed)?;
        let lock = private(OpenOptions::new().create(true).truncate(true))
            .open(directory.join(LOCK))
            .with_context(failed)?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                bail!("another gateway instance uses the directory in GATEWAY_BUFFER_DIRECTORY")
            }
            Err(TryLockError::Error(error)) => return Err(error).with_context(failed),
        }
        Ok(Self {
            directory: directory.to_owned(),
            _lock: lock,
        })
    }

    /// Returns once the file would survive a power failure.
    pub(super) fn write(&self, name: &str, body: &[u8]) -> io::Result<()> {
        let path = self.directory.join(name);
        let unfinished = path.with_extension(UNFINISHED);
        let written = private(OpenOptions::new().create(true).truncate(true))
            .open(&unfinished)
            .and_then(|mut file| {
                file.write_all(body)?;
                file.sync_all()?;
                fs::rename(&unfinished, &path)?;
                File::open(&self.directory)?.sync_all()
            });
        if written.is_err() {
            let _ = fs::remove_file(&unfinished);
            let _ = fs::remove_file(&path);
        }
        written
    }

    pub(super) fn remove(&self, name: &str) -> io::Result<()> {
        fs::remove_file(self.directory.join(name))
    }

    /// The names and contents of all finished files.
    pub(super) fn read(&self) -> Result<Vec<(String, Vec<u8>)>> {
        let mut stored = Vec::new();
        for entry in fs::read_dir(&self.directory)? {
            let path = entry?.path();
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if name == LOCK {
                continue;
            }
            if path.extension().is_some_and(|end| end == UNFINISHED) {
                fs::remove_file(&path)?;
                continue;
            }
            // The root of a volume can hold directories of the file system.
            if path.is_file() {
                stored.push((name.to_owned(), fs::read(&path)?));
            }
        }
        Ok(stored)
    }
}

fn private(options: &mut OpenOptions) -> &mut OpenOptions {
    options.write(true).mode(0o600)
}
