use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::rng;
use crate::error::{Error, Result};

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SpendToken {
    pub t: [u8; 32],
    pub n: [u8; 32],
    pub epoch: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ProfileCreds {
    pub profile: String,
    pub namespace: String,
    pub cap: String,
    pub http_endpoint: String,
    pub noise_endpoint: String,
    pub server_pk: String,
    pub client_sk: String,
    pub client_pk: String,
    #[serde(default)]
    pub tokens: Vec<SpendToken>,
}

impl Drop for ProfileCreds {
    fn drop(&mut self) {
        self.client_sk.zeroize();
        for token in &mut self.tokens {
            token.zeroize();
        }
    }
}

pub fn validate_store_dir(store: &Path) -> Result<PathBuf> {
    let display = store.to_string_lossy();
    if display == "/workspace" || display.starts_with("/workspace/") {
        return Err(Error::Message(
            "refusing to store AMCP keys under /workspace".to_string(),
        ));
    }
    if store.exists() {
        let canonical = fs::canonicalize(store)?;
        let canon = canonical.to_string_lossy();
        if canon == "/workspace" || canon.starts_with("/workspace/") {
            return Err(Error::Message(
                "refusing to store AMCP keys under /workspace".to_string(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&canonical)?.permissions().mode();
            if mode & 0o077 != 0 {
                return Err(Error::Message(
                    "AMCP store directory must not be group/other accessible".to_string(),
                ));
            }
        }
        Ok(canonical)
    } else {
        Ok(store.to_path_buf())
    }
}

pub fn ensure_store_dir(store: &Path) -> Result<PathBuf> {
    validate_store_dir(store)?;
    fs::create_dir_all(store)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(store, fs::Permissions::from_mode(0o700))?;
    }
    validate_store_dir(store)
}

pub fn profile_path(store: &Path, profile: &str) -> PathBuf {
    store.join(format!("{profile}.json"))
}

pub fn save_profile(store: &Path, creds: &ProfileCreds) -> Result<()> {
    let store = ensure_store_dir(store)?;
    let path = profile_path(&store, &creds.profile);
    let bytes = serde_json::to_vec_pretty(creds)?;
    let tmp = store.join(format!(".{}.tmp", creds.profile));
    {
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut handle = opts.open(&tmp)?;
        handle.write_all(&bytes)?;
        handle.sync_all()?;
    }
    fs::rename(&tmp, &path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

pub fn load_profile(store: &Path, profile: &str) -> Result<ProfileCreds> {
    let store = validate_store_dir(store)?;
    let path = profile_path(&store, profile);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path.exists() {
            let mode = fs::metadata(&path)?.permissions().mode();
            if mode & 0o077 != 0 {
                return Err(Error::Message(
                    "AMCP credential file must not be group/other accessible".to_string(),
                ));
            }
        }
    }
    let raw = fs::read_to_string(&path)?;
    Ok(serde_json::from_str(&raw)?)
}

pub fn generate_client_static() -> Result<([u8; 32], [u8; 32])> {
    let sk = rng::random_bytes::<32>()?;
    let secret = x25519_dalek::StaticSecret::from(sk);
    let pk = x25519_dalek::PublicKey::from(&secret).to_bytes();
    Ok((sk, pk))
}
