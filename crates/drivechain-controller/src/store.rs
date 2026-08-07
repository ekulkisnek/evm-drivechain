use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{Input, State};

const STORE_VERSION: u16 = 1;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("state serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported controller store version {0}")]
    UnsupportedVersion(u16),
    #[error("controller snapshot checksum mismatch")]
    Checksum,
    #[error("manifest hash does not match controller database")]
    ManifestMismatch,
    #[error("state transition rejected: {0}")]
    Transition(#[from] crate::Error),
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    version: u16,
    manifest_hash: String,
    generation: u64,
    state: State,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    checksum: String,
    snapshot: Snapshot,
}

/// Single-writer, crash-consistent controller store.
///
/// Each accepted transition is serialized to a temporary file, fsynced,
/// atomically renamed over the prior snapshot, and followed by a directory
/// fsync. Derived indexes can therefore always be rebuilt from `State::chain`.
pub struct Store {
    path: PathBuf,
    snapshot: Snapshot,
}

impl Store {
    pub fn open(path: impl AsRef<Path>, manifest_hash: &str) -> Result<Self, StoreError> {
        let path = path.as_ref().to_path_buf();
        if !path.exists() {
            let store = Self {
                path,
                snapshot: Snapshot {
                    version: STORE_VERSION,
                    manifest_hash: manifest_hash.into(),
                    generation: 0,
                    state: State::default(),
                },
            };
            store.persist()?;
            return Ok(store);
        }
        let mut bytes = Vec::new();
        File::open(&path)?.read_to_end(&mut bytes)?;
        let envelope: Envelope = serde_json::from_slice(&bytes)?;
        if envelope.snapshot.version != STORE_VERSION {
            return Err(StoreError::UnsupportedVersion(envelope.snapshot.version));
        }
        if envelope.snapshot.manifest_hash != manifest_hash {
            return Err(StoreError::ManifestMismatch);
        }
        let canonical = serde_json::to_vec(&envelope.snapshot)?;
        if hex::encode(Sha256::digest(&canonical)) != envelope.checksum {
            return Err(StoreError::Checksum);
        }
        Ok(Self {
            path,
            snapshot: envelope.snapshot,
        })
    }

    pub fn state(&self) -> &State {
        &self.snapshot.state
    }
    pub fn generation(&self) -> u64 {
        self.snapshot.generation
    }

    pub fn apply(&mut self, input: Input) -> Result<(), StoreError> {
        let mut next = self.snapshot.state.clone();
        next.apply(input)?;
        let old = self.snapshot.clone();
        self.snapshot.state = next;
        self.snapshot.generation = self
            .snapshot
            .generation
            .checked_add(1)
            .ok_or_else(|| std::io::Error::other("generation overflow"))?;
        if let Err(error) = self.persist() {
            self.snapshot = old;
            return Err(error);
        }
        Ok(())
    }

    pub fn verify_rebuild(&self) -> Result<(), StoreError> {
        let mut rebuilt = State::default();
        for block in self.snapshot.state.chain() {
            rebuilt.apply(Input::Connect {
                block: block.clone(),
            })?;
        }
        if rebuilt != self.snapshot.state {
            return Err(StoreError::Checksum);
        }
        Ok(())
    }

    fn persist(&self) -> Result<(), StoreError> {
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let canonical = serde_json::to_vec(&self.snapshot)?;
        let envelope = Envelope {
            checksum: hex::encode(Sha256::digest(&canonical)),
            snapshot: self.snapshot.clone(),
        };
        let bytes = serde_json::to_vec(&envelope)?;
        let tmp = self
            .path
            .with_extension(format!("tmp.{}", std::process::id()));
        let mut file = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, &self.path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Deposit, ParentBlock};

    fn temporary_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "evmdc-{name}-{}-{}.json",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ))
    }

    fn block() -> ParentBlock {
        ParentBlock {
            hash: "01".into(),
            previous_hash: "00".into(),
            height: 1,
            deposits: vec![Deposit {
                outpoint: "aa:0".into(),
                sequence: 0,
                recipient: "1111111111111111111111111111111111111111".into(),
                value_sats: 7,
            }],
        }
    }

    #[test]
    fn durable_restart_and_rebuild_match() {
        let path = temporary_path("restart");
        let _ = fs::remove_file(&path);
        let mut store = Store::open(&path, "manifest-a").unwrap();
        store.apply(Input::Connect { block: block() }).unwrap();
        let generation = store.generation();
        drop(store);
        let reopened = Store::open(&path, "manifest-a").unwrap();
        assert_eq!(reopened.generation(), generation);
        reopened.verify_rebuild().unwrap();
        assert_eq!(
            reopened
                .state()
                .balance("1111111111111111111111111111111111111111"),
            7
        );
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn wrong_manifest_fails_closed() {
        let path = temporary_path("identity");
        let _ = fs::remove_file(&path);
        drop(Store::open(&path, "manifest-a").unwrap());
        assert!(matches!(
            Store::open(&path, "manifest-b"),
            Err(StoreError::ManifestMismatch)
        ));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn corrupted_snapshot_fails_closed() {
        let path = temporary_path("corrupt");
        let _ = fs::remove_file(&path);
        drop(Store::open(&path, "manifest-a").unwrap());
        let mut bytes = fs::read(&path).unwrap();
        let last = bytes.len() - 2;
        bytes[last] = if bytes[last] == b'0' { b'1' } else { b'0' };
        fs::write(&path, bytes).unwrap();
        assert!(Store::open(&path, "manifest-a").is_err());
        fs::remove_file(path).unwrap();
    }
}
