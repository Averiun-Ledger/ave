//! # Store module.
//!

use crate::config::{AveInternalDBConfig, AveInternalDBFeatureConfig};

#[cfg(feature = "sqlite")]
use ave_actors::SqliteManager;
use ave_actors::{Actor, ActorContext, ActorError, EncryptedKey, MachineSpec};
use ave_actors::{
    BatchWrite, Collection, DbManager, Durability, PersistentActor, State,
    StoreError,
};
#[cfg(feature = "rocksdb")]
use ave_actors::{RocksDbManager, RocksDbStore};

use async_trait::async_trait;
use borsh::{BorshDeserialize, BorshSerialize};
use std::sync::Arc;

pub enum Database {
    #[cfg(feature = "rocksdb")]
    RocksDb(RocksDbManager),
    #[cfg(feature = "sqlite")]
    SQLite(SqliteManager),
}

impl Database {
    pub fn open(
        config: &AveInternalDBConfig,
        spec: Option<MachineSpec>,
    ) -> Result<Self, StoreError> {
        // Passive permission check before opening the database
        #[cfg(feature = "rocksdb")]
        #[allow(irrefutable_let_patterns)]
        if let AveInternalDBFeatureConfig::Rocksdb { .. } = &config.db {
            check_dir_writable(&config.db.path())
                .map_err(|e| StoreError::CreateStore { reason: e })?;
        }
        #[cfg(feature = "sqlite")]
        #[allow(irrefutable_let_patterns)]
        if let AveInternalDBFeatureConfig::Sqlite { .. } = &config.db {
            check_dir_writable(&config.db.path())
                .map_err(|e| StoreError::CreateStore { reason: e })?;
        }

        match &config.db {
            #[cfg(feature = "rocksdb")]
            AveInternalDBFeatureConfig::Rocksdb { .. } => {
                let manager = RocksDbManager::new(
                    &config.db.path(),
                    if config.durability {
                        Durability::Sync
                    } else {
                        Durability::Relaxed
                    },
                    spec,
                )?;
                Ok(Database::RocksDb(manager))
            }
            #[cfg(feature = "sqlite")]
            AveInternalDBFeatureConfig::Sqlite { .. } => {
                let manager = SqliteManager::new(
                    &config.db.path(),
                    if config.durability {
                        Durability::Sync
                    } else {
                        Durability::Relaxed
                    },
                    spec,
                )?;
                Ok(Self::SQLite(manager))
            }
        }
    }
}

/// Check that a directory exists and is writable.
/// If it does not exist, check the nearest existing ancestor.
/// Single canonical copy: the former duplicates in `helpers::db` and
/// `node` were removed. Symlinks are accepted (operators mount disks
/// through them); the probe is best-effort, the database open itself
/// is the enforcement point.
pub(crate) fn check_dir_writable(path: &std::path::Path) -> Result<(), String> {
    let target = if path.exists() {
        if !path.is_dir() {
            return Err(format!(
                "'{}' exists but is not a directory",
                path.display()
            ));
        }
        path
    } else {
        let mut ancestor = path;
        while !ancestor.exists() {
            match ancestor.parent() {
                Some(p) => ancestor = p,
                None => {
                    return Err(format!(
                        "'{}' does not exist and has no existing parent",
                        path.display()
                    ));
                }
            }
        }
        if !ancestor.is_dir() {
            return Err(format!(
                "ancestor '{}' exists but is not a directory",
                ancestor.display()
            ));
        }
        ancestor
    };

    let test_file =
        target.join(format!(".ave_write_test.{}", std::process::id()));
    // Exclusive create: never truncate a pre-existing file or follow a
    // pre-existing symlink at the probe path.
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&test_file)
    {
        Ok(_) => {
            let _ = std::fs::remove_file(&test_file);
        }
        Err(e) => {
            return Err(format!("'{}' is not writable: {e}", target.display()));
        }
    }

    Ok(())
}

impl DbManager<DbCollection, DbCollection> for Database {
    fn create_collection(
        &self,
        name: &str,
        prefix: &str,
    ) -> Result<DbCollection, StoreError> {
        match self {
            #[cfg(feature = "rocksdb")]
            Database::RocksDb(manager) => {
                let store = manager.create_collection(name, prefix)?;
                Ok(DbCollection::RocksDb(store))
            }
            #[cfg(feature = "sqlite")]
            Self::SQLite(manager) => {
                let store = manager.create_collection(name, prefix)?;
                Ok(DbCollection::SQLite(store))
            }
        }
    }

    fn create_state(
        &self,
        name: &str,
        prefix: &str,
    ) -> Result<DbCollection, StoreError> {
        match self {
            #[cfg(feature = "rocksdb")]
            Database::RocksDb(manager) => {
                let store = manager.create_state(name, prefix)?;
                Ok(DbCollection::RocksDb(store))
            }
            #[cfg(feature = "sqlite")]
            Self::SQLite(manager) => {
                let store = manager.create_state(name, prefix)?;
                Ok(DbCollection::SQLite(store))
            }
        }
    }

    fn batch_writer(&self) -> Option<Box<dyn BatchWrite>> {
        match self {
            #[cfg(feature = "rocksdb")]
            Database::RocksDb(manager) => manager.batch_writer(),
            #[cfg(feature = "sqlite")]
            Self::SQLite(manager) => manager.batch_writer(),
        }
    }

    fn stop(self) -> Result<(), StoreError> {
        match self {
            #[cfg(feature = "rocksdb")]
            Database::RocksDb(manager) => manager.stop(),
            #[cfg(feature = "sqlite")]
            Self::SQLite(manager) => manager.stop(),
        }
    }

    fn purge_scopes(
        &self,
        scopes: &[ave_actors::PurgeScope<'_>],
    ) -> Result<(), StoreError> {
        match self {
            #[cfg(feature = "rocksdb")]
            Database::RocksDb(manager) => manager.purge_scopes(scopes),
            #[cfg(feature = "sqlite")]
            Self::SQLite(manager) => manager.purge_scopes(scopes),
        }
    }
}

impl DbManager<DbCollection, DbCollection> for Arc<Database> {
    fn create_collection(
        &self,
        name: &str,
        prefix: &str,
    ) -> Result<DbCollection, StoreError> {
        self.as_ref().create_collection(name, prefix)
    }

    fn create_state(
        &self,
        name: &str,
        prefix: &str,
    ) -> Result<DbCollection, StoreError> {
        self.as_ref().create_state(name, prefix)
    }

    fn batch_writer(&self) -> Option<Box<dyn BatchWrite>> {
        self.as_ref().batch_writer()
    }

    fn stop(self) -> Result<(), StoreError>
    where
        Self: Sized,
    {
        // The real shutdown is performed on the owned `Database` after removing
        // this helper from the actor system.
        Ok(())
    }

    fn purge_scopes(
        &self,
        scopes: &[ave_actors::PurgeScope<'_>],
    ) -> Result<(), StoreError> {
        self.as_ref().purge_scopes(scopes)
    }
}

pub enum DbCollection {
    #[cfg(feature = "rocksdb")]
    RocksDb(RocksDbStore),
    #[cfg(feature = "sqlite")]
    SQLite(ave_actors::SqliteCollection),
}

impl Collection for DbCollection {
    fn name(&self) -> &str {
        match self {
            #[cfg(feature = "rocksdb")]
            DbCollection::RocksDb(store) => Collection::name(store),
            #[cfg(feature = "sqlite")]
            Self::SQLite(store) => Collection::name(store),
        }
    }

    fn get(&self, key: &str) -> Result<Vec<u8>, StoreError> {
        match self {
            #[cfg(feature = "rocksdb")]
            DbCollection::RocksDb(store) => Collection::get(store, key),
            #[cfg(feature = "sqlite")]
            Self::SQLite(store) => Collection::get(store, key),
        }
    }

    fn put(&mut self, key: &str, data: &[u8]) -> Result<(), StoreError> {
        match self {
            #[cfg(feature = "rocksdb")]
            DbCollection::RocksDb(store) => Collection::put(store, key, data),
            #[cfg(feature = "sqlite")]
            Self::SQLite(store) => Collection::put(store, key, data),
        }
    }

    fn del(&mut self, key: &str) -> Result<(), StoreError> {
        match self {
            #[cfg(feature = "rocksdb")]
            DbCollection::RocksDb(store) => Collection::del(store, key),
            #[cfg(feature = "sqlite")]
            Self::SQLite(store) => Collection::del(store, key),
        }
    }

    fn iter<'a>(
        &'a self,
        reverse: bool,
    ) -> Result<
        Box<dyn Iterator<Item = Result<(String, Vec<u8>), StoreError>> + 'a>,
        StoreError,
    > {
        match self {
            #[cfg(feature = "rocksdb")]
            DbCollection::RocksDb(store) => Collection::iter(store, reverse),
            #[cfg(feature = "sqlite")]
            Self::SQLite(store) => Collection::iter(store, reverse),
        }
    }

    fn purge(&mut self) -> Result<(), StoreError> {
        match self {
            #[cfg(feature = "rocksdb")]
            DbCollection::RocksDb(store) => Collection::purge(store),
            #[cfg(feature = "sqlite")]
            Self::SQLite(store) => Collection::purge(store),
        }
    }

    fn last(&self) -> Result<Option<(String, Vec<u8>)>, StoreError> {
        match self {
            #[cfg(feature = "rocksdb")]
            DbCollection::RocksDb(store) => Collection::last(store),
            #[cfg(feature = "sqlite")]
            Self::SQLite(store) => Collection::last(store),
        }
    }
}

impl State for DbCollection {
    fn name(&self) -> &str {
        match self {
            #[cfg(feature = "rocksdb")]
            DbCollection::RocksDb(store) => State::name(store),
            #[cfg(feature = "sqlite")]
            Self::SQLite(store) => State::name(store),
        }
    }

    fn get(&self) -> Result<Vec<u8>, StoreError> {
        match self {
            #[cfg(feature = "rocksdb")]
            DbCollection::RocksDb(store) => State::get(store),
            #[cfg(feature = "sqlite")]
            Self::SQLite(store) => State::get(store),
        }
    }

    fn put(&mut self, data: &[u8]) -> Result<(), StoreError> {
        match self {
            #[cfg(feature = "rocksdb")]
            DbCollection::RocksDb(store) => State::put(store, data),
            #[cfg(feature = "sqlite")]
            Self::SQLite(store) => State::put(store, data),
        }
    }

    fn del(&mut self) -> Result<(), StoreError> {
        match self {
            #[cfg(feature = "rocksdb")]
            DbCollection::RocksDb(store) => State::del(store),
            #[cfg(feature = "sqlite")]
            Self::SQLite(store) => State::del(store),
        }
    }

    fn purge(&mut self) -> Result<(), StoreError> {
        match self {
            #[cfg(feature = "rocksdb")]
            DbCollection::RocksDb(store) => State::purge(store),
            #[cfg(feature = "sqlite")]
            Self::SQLite(store) => State::purge(store),
        }
    }

    fn compare_and_swap(
        &mut self,
        old: Option<&[u8]>,
        new: &[u8],
    ) -> Result<bool, StoreError> {
        match self {
            #[cfg(feature = "rocksdb")]
            DbCollection::RocksDb(store) => {
                State::compare_and_swap(store, old, new)
            }
            #[cfg(feature = "sqlite")]
            Self::SQLite(store) => State::compare_and_swap(store, old, new),
        }
    }
}

#[async_trait]
pub trait Storable: PersistentActor
where
    <Self as Actor>::Event: BorshSerialize + BorshDeserialize,
{
    async fn init_store(
        &mut self,
        name: &str,
        prefix: Option<String>,
        encrypt: bool,
        ctx: &mut ActorContext<Self>,
    ) -> Result<(), ActorError> {
        // Gets database
        let db = match ctx.system().get_helper::<Arc<Database>>("store") {
            Some(db) => db,
            None => {
                return Err(ActorError::Helper {
                    name: "store".to_string(),
                    reason: "Not found".to_string(),
                });
            }
        };
        // Encrypted store?
        let encrypt_key = if encrypt {
            if let Some(encrypt_key) =
                ctx.system().get_helper::<EncryptedKey>("encrypted_key")
            {
                Some(encrypt_key)
            } else {
                return Err(ActorError::Helper {
                    name: "encrypted_key".to_string(),
                    reason: "Not found".to_string(),
                });
            }
        } else {
            None
        };

        // Start store
        self.start_store(name, prefix.as_deref(), ctx, db.clone(), encrypt_key)
            .await?;
        Ok(())
    }
}
