use std::{
    fs, io,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

use crate::{BundleName, Revision, Seen, Stream, crypto::sha256};

/// The newest encrypted objects this machine has accepted, kept as files.
///
/// Nothing in it is trusted by itself. A file is only used if its hash is the one
/// the [`Witness`](crate::Witness) recorded, so it can be deleted or damaged
/// without harm. Failures to write are ignored for the same reason.
pub(crate) struct Cache {
    directory: PathBuf,
}

impl Cache {
    pub fn new(directory: PathBuf) -> Self {
        Self { directory }
    }

    fn folder(&self, stream: &Stream) -> PathBuf {
        self.directory.join(stream.to_string())
    }

    /// Call this before recording the revision as seen. Then the file is there
    /// for any revision that is recorded.
    pub fn put(&self, stream: &Stream, revision: Revision, bytes: &[u8]) {
        let _ = self.try_put(stream, revision, bytes);
    }

    fn try_put(&self, stream: &Stream, revision: Revision, bytes: &[u8]) -> io::Result<()> {
        let folder = self.folder(stream);
        let path = folder.join(revision.file_name());
        if path.exists() {
            return Ok(());
        }
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&folder)?;
        let staged = folder.join(format!(
            "{}-{:x}.new",
            std::process::id(),
            fastrand::u64(..)
        ));
        fs::write(&staged, bytes)?;
        fs::rename(&staged, &path).inspect_err(|_| {
            let _ = fs::remove_file(&staged);
        })
    }

    pub fn get(&self, stream: &Stream, seen: &Seen) -> Option<Vec<u8>> {
        let path = self.folder(stream).join(seen.revision.file_name());
        let bytes = fs::read(&path).ok()?;
        if sha256(&bytes) != seen.hash {
            // Damaged. Out of the way, so that a good copy can replace it.
            let _ = fs::remove_file(path);
            return None;
        }
        Some(bytes)
    }

    /// The bundles that may have a copy, in order.
    pub fn bundles(&self) -> Vec<BundleName> {
        let Ok(folders) = fs::read_dir(self.directory.join("bundles")) else {
            return Vec::new();
        };
        let mut names: Vec<BundleName> = folders
            .flatten()
            .filter_map(|folder| folder.file_name().to_str()?.parse().ok())
            .collect();
        names.sort();
        names
    }

    /// Removes revisions older than the one in use.
    pub fn prune(&self, stream: &Stream, current: Revision) {
        let Ok(files) = fs::read_dir(self.folder(stream)) else {
            return;
        };
        for path in files.flatten().map(|file| file.path()) {
            if revision_of(&path).is_some_and(|revision| revision < current) {
                let _ = fs::remove_file(path);
            }
        }
    }
}

fn revision_of(path: &Path) -> Option<Revision> {
    Revision::from_file_name(path.file_name()?.to_str()?)
}
