use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};
use zeroize::Zeroize;

use super::constants::{EPOCH_GRACE_SECS, EPOCH_LAG, EPOCH_SECS, MLKEM768_DK_SEED_LEN};
use super::rng;
use crate::error::{Error, Result};

pub struct AmcpState {
    path: PathBuf,
    conn: Connection,
    pub master: [u8; 32],
    pub noise_secret: [u8; 32],
    pub noise_public: [u8; 32],
    pub mlkem_seed: [u8; MLKEM768_DK_SEED_LEN],
}

impl Drop for AmcpState {
    fn drop(&mut self) {
        self.master.zeroize();
        self.noise_secret.zeroize();
        self.mlkem_seed.zeroize();
    }
}

impl AmcpState {
    pub fn open(data_dir: &Path) -> Result<Self> {
        let dir = data_dir.join("amcp");
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
        let path = dir.join("state.sqlite");
        let conn = Connection::open(&path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS invites (
                invite_hash BLOB PRIMARY KEY,
                namespace TEXT NOT NULL,
                cap TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                consumed INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS clients (
                client_pk BLOB PRIMARY KEY,
                namespace TEXT NOT NULL,
                cap TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS spent_nullifiers (
                epoch INTEGER NOT NULL,
                nullifier BLOB NOT NULL,
                PRIMARY KEY (epoch, nullifier)
            );
            CREATE TABLE IF NOT EXISTS ns_quarantine (
                namespace TEXT PRIMARY KEY,
                quarantined INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS staging_idempotency (
                namespace TEXT NOT NULL,
                idempotency_key BLOB NOT NULL,
                PRIMARY KEY (namespace, idempotency_key)
            );
            CREATE TABLE IF NOT EXISTS mint_quota (
                client_pk BLOB NOT NULL,
                epoch INTEGER NOT NULL,
                minted INTEGER NOT NULL,
                PRIMARY KEY (client_pk, epoch)
            );
            CREATE TABLE IF NOT EXISTS spent_mint_macs (
                mac BLOB PRIMARY KEY
            );
            "#,
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        }
        let mut state = Self {
            path,
            conn,
            master: [0u8; 32],
            noise_secret: [0u8; 32],
            noise_public: [0u8; 32],
            mlkem_seed: [0u8; MLKEM768_DK_SEED_LEN],
        };
        state.load_or_create_keys()?;
        Ok(state)
    }

    fn load_or_create_keys(&mut self) -> Result<()> {
        if let Some(master) = self.meta_get("master")? {
            self.master.copy_from_slice(&master);
        } else {
            rng::fill(&mut self.master)?;
            self.meta_put("master", &self.master)?;
        }
        if let Some(secret) = self.meta_get("noise_secret")? {
            self.noise_secret.copy_from_slice(&secret);
        } else {
            rng::fill(&mut self.noise_secret)?;
            self.meta_put("noise_secret", &self.noise_secret)?;
        }
        let secret = x25519_dalek::StaticSecret::from(self.noise_secret);
        self.noise_public = x25519_dalek::PublicKey::from(&secret).to_bytes();
        if let Some(seed) = self.meta_get("mlkem_seed")? {
            if seed.len() != MLKEM768_DK_SEED_LEN {
                return Err(Error::Message("invalid mlkem seed length".to_string()));
            }
            self.mlkem_seed.copy_from_slice(&seed);
        } else {
            rng::fill(&mut self.mlkem_seed)?;
            self.meta_put("mlkem_seed", &self.mlkem_seed)?;
        }
        Ok(())
    }

    fn meta_get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.conn
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()
            .map_err(Into::into)
    }

    fn meta_put(&self, key: &str, value: &[u8]) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn create_invite(&self, namespace: &str, cap: &str, ttl_secs: u64) -> Result<[u8; 32]> {
        let invite = rng::random_bytes::<32>()?;
        let hash = blake3::hash(&invite);
        let expires = now_unix().saturating_add(ttl_secs);
        self.conn.execute(
            "INSERT INTO invites (invite_hash, namespace, cap, expires_at, consumed) VALUES (?1, ?2, ?3, ?4, 0)",
            params![hash.as_bytes().as_slice(), namespace, cap, expires as i64],
        )?;
        Ok(invite)
    }

    pub fn consume_invite(&self, invite: &[u8], client_pk: &[u8; 32]) -> Result<(String, String)> {
        let hash = blake3::hash(invite);
        let row: Option<(String, String, i64, i64)> = self
            .conn
            .query_row(
                "SELECT namespace, cap, expires_at, consumed FROM invites WHERE invite_hash = ?1",
                params![hash.as_bytes().as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        let Some((ns, cap, expires, consumed)) = row else {
            return Err(Error::Unauthorized);
        };
        if consumed != 0 || (expires as u64) < now_unix() {
            return Err(Error::Unauthorized);
        }
        self.conn.execute(
            "UPDATE invites SET consumed = 1 WHERE invite_hash = ?1",
            params![hash.as_bytes().as_slice()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO clients (client_pk, namespace, cap) VALUES (?1, ?2, ?3)",
            params![client_pk.as_slice(), ns, cap],
        )?;
        Ok((ns, cap))
    }

    pub fn lookup_client(&self, client_pk: &[u8; 32]) -> Result<Option<(String, String)>> {
        self.conn
            .query_row(
                "SELECT namespace, cap FROM clients WHERE client_pk = ?1",
                params![client_pk.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn is_quarantined(&self, namespace: &str) -> Result<bool> {
        let flag: Option<i64> = self
            .conn
            .query_row(
                "SELECT quarantined FROM ns_quarantine WHERE namespace = ?1",
                params![namespace],
                |row| row.get(0),
            )
            .optional()?;
        Ok(flag.unwrap_or(0) != 0)
    }

    pub fn set_quarantine(&self, namespace: &str, quarantined: bool) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO ns_quarantine (namespace, quarantined) VALUES (?1, ?2)",
            params![namespace, if quarantined { 1 } else { 0 }],
        )?;
        Ok(())
    }

    pub fn remember_mint_mac(&self, mac: &[u8]) -> Result<bool> {
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO spent_mint_macs (mac) VALUES (?1)",
            params![mac],
        )?;
        Ok(inserted == 1)
    }

    pub fn spend_nullifier(&self, epoch: u64, nullifier: &[u8; 32]) -> Result<bool> {
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO spent_nullifiers (epoch, nullifier) VALUES (?1, ?2)",
            params![epoch as i64, nullifier.as_slice()],
        )?;
        Ok(inserted == 1)
    }

    pub fn gc_nullifiers(&self, epoch_secs: u64, grace_secs: u64, now: u64) -> Result<()> {
        let _ = grace_secs;
        let epoch = now / epoch_secs.max(1);
        let min_keep = epoch.saturating_sub(EPOCH_LAG);
        self.conn.execute(
            "DELETE FROM spent_nullifiers WHERE epoch < ?1",
            params![min_keep as i64],
        )?;
        self.conn.execute(
            "DELETE FROM mint_quota WHERE epoch < ?1",
            params![min_keep as i64],
        )?;
        Ok(())
    }

    pub fn record_mint(
        &self,
        client_pk: &[u8; 32],
        epoch: u64,
        count: usize,
        quota: usize,
    ) -> Result<()> {
        let current: i64 = self
            .conn
            .query_row(
                "SELECT minted FROM mint_quota WHERE client_pk = ?1 AND epoch = ?2",
                params![client_pk.as_slice(), epoch as i64],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(0);
        if current as usize + count > quota {
            return Err(Error::Message("mint quota exceeded".to_string()));
        }
        self.conn.execute(
            "INSERT INTO mint_quota (client_pk, epoch, minted) VALUES (?1, ?2, ?3)
             ON CONFLICT(client_pk, epoch) DO UPDATE SET minted = minted + ?3",
            params![client_pk.as_slice(), epoch as i64, count as i64],
        )?;
        Ok(())
    }

    pub fn remember_idempotency(&self, namespace: &str, key: &[u8]) -> Result<bool> {
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO staging_idempotency (namespace, idempotency_key) VALUES (?1, ?2)",
            params![namespace, key],
        )?;
        Ok(inserted == 1)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn current_epoch(epoch_secs: u64) -> u64 {
    now_unix() / epoch_secs.max(1)
}

pub fn accepted_epochs(epoch_secs: u64, grace_secs: u64) -> Vec<u64> {
    let _ = grace_secs;
    accepted_epochs_at(epoch_secs, now_unix(), EPOCH_LAG)
}

pub fn accepted_epochs_at(epoch_secs: u64, now: u64, lag: u64) -> Vec<u64> {
    let epoch = now / epoch_secs.max(1);
    let mut out = vec![epoch];
    for step in 1..=lag {
        if epoch >= step {
            out.push(epoch - step);
        }
    }
    out
}

pub fn epoch_accepted(epoch_secs: u64, request_epoch: u64, now: u64) -> bool {
    accepted_epochs_at(epoch_secs, now, EPOCH_LAG).contains(&request_epoch)
}

pub fn default_gc(state: &AmcpState) -> Result<()> {
    state.gc_nullifiers(EPOCH_SECS, EPOCH_GRACE_SECS, now_unix())
}
