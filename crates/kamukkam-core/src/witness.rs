use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{self, Write},
    path::PathBuf,
    sync::Mutex,
};

use serde::{Deserialize, Serialize};

use crate::{Error, Result, Revision, Stream};

/// The newest revision of a stream this machine has accepted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seen {
    pub revision: Revision,
    /// Hash of the encrypted object.
    pub hash: String,
}

/// A local memory of accepted revisions, used to notice when a store goes
/// backwards or changes history. Use a separate witness for each store.
pub trait Witness: Send + Sync {
    fn get(&self, stream: &Stream) -> Result<Option<Seen>>;

    /// Records a revision that has passed every other check.
    ///
    /// Must be atomic. An older revision than the one recorded is ignored,
    /// because another reader may have moved on in the meantime. The same
    /// revision with different content is [`Error::ContentChanged`].
    fn record(&self, stream: &Stream, seen: Seen) -> Result<()>;
}

type Entries = BTreeMap<String, Seen>;

fn advance(entries: &mut Entries, stream: &Stream, seen: Seen) -> Result<bool> {
    let key = stream.to_string();
    match entries.get(&key) {
        Some(old) if old.revision > seen.revision => Ok(false),
        Some(old) if old.revision == seen.revision => {
            if old.hash != seen.hash {
                return Err(Error::ContentChanged {
                    stream: stream.clone(),
                    revision: seen.revision,
                });
            }
            Ok(false)
        }
        _ => {
            entries.insert(key, seen);
            Ok(true)
        }
    }
}

/// Remembers revisions for the lifetime of the process.
#[derive(Debug, Default)]
pub struct MemoryWitness(Mutex<Entries>);

impl Witness for MemoryWitness {
    fn get(&self, stream: &Stream) -> Result<Option<Seen>> {
        let entries = self.0.lock().unwrap_or_else(|e| e.into_inner());
        Ok(entries.get(&stream.to_string()).cloned())
    }

    fn record(&self, stream: &Stream, seen: Seen) -> Result<()> {
        let mut entries = self.0.lock().unwrap_or_else(|e| e.into_inner());
        advance(&mut entries, stream, seen).map(drop)
    }
}

/// Remembers revisions in a file shared by every process on the machine.
///
/// The file is replaced atomically. A separate lock file serialises updates.
#[derive(Debug)]
pub struct FileWitness {
    path: PathBuf,
}

impl FileWitness {
    /// The parent directory must exist. The file is created when first needed.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    fn beside(&self, suffix: &str) -> PathBuf {
        let mut path = self.path.clone().into_os_string();
        path.push(suffix);
        path.into()
    }

    fn load(&self) -> Result<Entries> {
        match std::fs::read(&self.path) {
            // A damaged file is an error. Starting afresh would drop the protection.
            Ok(bytes) => Ok(serde_json::from_slice(&bytes).map_err(io::Error::from)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Entries::new()),
            Err(e) => Err(e.into()),
        }
    }
}

impl Witness for FileWitness {
    fn get(&self, stream: &Stream) -> Result<Option<Seen>> {
        Ok(self.load()?.remove(&stream.to_string()))
    }

    fn record(&self, stream: &Stream, seen: Seen) -> Result<()> {
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.beside(".lock"))?;
        lock.lock()?;
        let mut entries = self.load()?;
        if advance(&mut entries, stream, seen)? {
            let staged = self.beside(".new");
            let mut file = File::create(&staged)?;
            file.write_all(&serde_json::to_vec_pretty(&entries).map_err(io::Error::from)?)?;
            file.sync_all()?;
            std::fs::rename(&staged, &self.path)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(revision: u32, hash: &str) -> Seen {
        Seen {
            revision: revision.try_into().unwrap(),
            hash: hash.to_owned(),
        }
    }

    fn check(witness: &dyn Witness) {
        let stream = Stream::Registry;
        assert_eq!(witness.get(&stream).unwrap(), None);
        witness.record(&stream, seen(2, "b")).unwrap();
        witness.record(&stream, seen(1, "a")).unwrap();
        witness.record(&stream, seen(2, "b")).unwrap();
        assert_eq!(witness.get(&stream).unwrap(), Some(seen(2, "b")));
        assert!(matches!(
            witness.record(&stream, seen(2, "x")),
            Err(Error::ContentChanged { .. })
        ));
        let other = Stream::Bundle("myapp".parse().unwrap());
        assert_eq!(witness.get(&other).unwrap(), None);
    }

    #[test]
    fn memory() {
        check(&MemoryWitness::default());
    }

    #[test]
    fn file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seen.json");
        check(&FileWitness::new(&path));
        let reopened = FileWitness::new(&path);
        assert_eq!(reopened.get(&Stream::Registry).unwrap(), Some(seen(2, "b")));

        std::fs::write(&path, "damaged").unwrap();
        assert!(reopened.get(&Stream::Registry).is_err());
    }

    #[test]
    fn file_updates_from_many_threads_are_not_lost() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seen.json");
        std::thread::scope(|scope| {
            for n in 0..8 {
                let path = &path;
                scope.spawn(move || {
                    let stream = Stream::Bundle(format!("app{n}").parse().unwrap());
                    FileWitness::new(path)
                        .record(&stream, seen(1, "a"))
                        .unwrap();
                });
            }
        });
        assert_eq!(FileWitness::new(&path).load().unwrap().len(), 8);
    }
}
