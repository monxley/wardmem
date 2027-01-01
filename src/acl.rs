use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::clock::is_expired;
use crate::error::{Error, Result};
use crate::hash::blake3_hex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    Read,
    Propose,
    WriteVerified,
    Promote,
}

impl Capability {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Propose => "propose",
            Self::WriteVerified => "write_verified",
            Self::Promote => "promote",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
#[value(rename_all = "snake_case")]
pub enum Role {
    Owner,
    Orchestrator,
    Agent,
    ExternalAgent,
    Auditor,
}

impl Role {
    pub fn allows_capability(self, cap: Capability) -> bool {
        match cap {
            Capability::Read => true,
            Capability::Propose => self != Self::Auditor,
            Capability::WriteVerified | Capability::Promote => {
                matches!(self, Self::Owner | Self::Orchestrator)
            }
        }
    }

    pub fn default_capabilities(self) -> Vec<Capability> {
        [
            Capability::Read,
            Capability::Propose,
            Capability::WriteVerified,
            Capability::Promote,
        ]
        .into_iter()
        .filter(|&cap| self.allows_capability(cap))
        .collect()
    }

    pub fn validate_namespaces(self, namespaces: &[String]) -> Result<()> {
        if self == Self::ExternalAgent
            && (namespaces.is_empty()
                || namespaces
                    .iter()
                    .any(|ns| crate::path::validate_namespace(ns).is_err()))
        {
            return Err(Error::Message(
                "external_agent requires explicit non-wildcard namespaces".into(),
            ));
        }
        Ok(())
    }

    fn infer(caps: &[Capability], namespaces: &[String]) -> Self {
        let promote = caps.contains(&Capability::Promote);
        let verified = caps.contains(&Capability::WriteVerified);
        if promote && verified && namespaces.iter().any(|ns| ns == "*") {
            Self::Owner
        } else if promote || verified {
            Self::Orchestrator
        } else if caps.contains(&Capability::Propose) {
            Self::Agent
        } else {
            Self::Auditor
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<Role>,
    pub token_hash: String,
    pub client_id: String,
    pub namespaces: Vec<String>,
    pub capabilities: Vec<Capability>,
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Principal {
    pub role: Role,
    pub client_id: String,
    pub namespaces: Vec<String>,
    pub capabilities: Vec<Capability>,
}

impl Principal {
    pub fn local_owner() -> Self {
        Self::for_local_stdio(Role::Owner, vec![]).expect("valid local owner defaults")
    }

    pub fn local_agent() -> Self {
        Self::for_local_stdio(Role::Agent, vec![]).expect("valid local agent defaults")
    }

    pub fn for_local_stdio(role: Role, mut namespaces: Vec<String>) -> Result<Self> {
        role.validate_namespaces(&namespaces)?;
        if namespaces.is_empty() {
            namespaces.push(if role == Role::Owner { "*" } else { "default" }.into());
        }
        for ns in &namespaces {
            if ns != "*" {
                crate::path::validate_namespace(ns)?;
            }
        }
        let name = clap::ValueEnum::to_possible_value(&role).expect("all roles are CLI values");
        Ok(Self {
            role,
            client_id: format!("local-{}", name.get_name()),
            namespaces,
            capabilities: role.default_capabilities(),
        })
    }

    pub fn has(&self, capability: Capability) -> bool {
        self.role.allows_capability(capability) && self.capabilities.contains(&capability)
    }

    pub fn allows_namespace(&self, namespace: &str) -> bool {
        self.namespaces
            .iter()
            .any(|ns| (ns == "*" && self.role != Role::ExternalAgent) || ns == namespace)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct TokenFile {
    tokens: Vec<TokenRecord>,
}

#[derive(Debug, Clone)]
pub struct TokenStore {
    path: PathBuf,
    records: Vec<TokenRecord>,
}

impl TokenStore {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let records = if path.exists() {
            let raw = fs::read_to_string(&path)?;
            if raw.trim().is_empty() {
                Vec::new()
            } else {
                serde_json::from_str::<TokenFile>(&raw)?.tokens
            }
        } else {
            Vec::new()
        };
        Ok(Self { path, records })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn add_token(
        &mut self,
        plaintext: &str,
        client_id: &str,
        namespaces: Vec<String>,
        capabilities: Vec<Capability>,
        expires_at: Option<String>,
    ) -> Result<()> {
        self.add_token_with_role(
            plaintext,
            client_id,
            namespaces,
            capabilities,
            None,
            expires_at,
        )
    }

    pub fn add_token_with_role(
        &mut self,
        plaintext: &str,
        client_id: &str,
        namespaces: Vec<String>,
        capabilities: Vec<Capability>,
        role: Option<Role>,
        expires_at: Option<String>,
    ) -> Result<()> {
        self.store_record(
            TokenRecord {
                role,
                token_hash: hash_token(plaintext),
                client_id: client_id.to_string(),
                namespaces,
                capabilities,
                expires_at,
            },
            false,
        )
    }

    pub fn reload(&mut self) -> Result<()> {
        let opened = Self::open(self.path.clone())?;
        self.records = opened.records;
        Ok(())
    }

    pub fn revoke_client(&mut self, client_id: &str) -> Result<usize> {
        let before = self.records.len();
        self.records.retain(|record| record.client_id != client_id);
        let removed = before.saturating_sub(self.records.len());
        if removed > 0 {
            self.persist()?;
        }
        Ok(removed)
    }

    pub fn rotate_client(
        &mut self,
        client_id: &str,
        plaintext: &str,
        namespaces: Vec<String>,
        capabilities: Vec<Capability>,
        expires_at: Option<String>,
    ) -> Result<()> {
        self.rotate_client_with_role(
            client_id,
            plaintext,
            namespaces,
            capabilities,
            None,
            expires_at,
        )
    }

    pub fn rotate_client_with_role(
        &mut self,
        client_id: &str,
        plaintext: &str,
        namespaces: Vec<String>,
        capabilities: Vec<Capability>,
        role: Option<Role>,
        expires_at: Option<String>,
    ) -> Result<()> {
        self.store_record(
            TokenRecord {
                role,
                token_hash: hash_token(plaintext),
                client_id: client_id.to_string(),
                namespaces,
                capabilities,
                expires_at,
            },
            true,
        )
    }

    fn store_record(&mut self, record: TokenRecord, rotate: bool) -> Result<()> {
        if let Some(role) = record.role {
            role.validate_namespaces(&record.namespaces)?;
            if record
                .capabilities
                .iter()
                .any(|&cap| !role.allows_capability(cap))
            {
                return Err(Error::Unauthorized);
            }
        }
        self.records.retain(|old| {
            old.token_hash != record.token_hash && (!rotate || old.client_id != record.client_id)
        });
        self.records.push(record);
        self.persist()
    }

    pub fn authenticate(&self, plaintext: &str) -> Result<Principal> {
        let candidate = hash_token(plaintext);
        let mut matched: Option<&TokenRecord> = None;
        for record in &self.records {
            if constant_time_eq(record.token_hash.as_bytes(), candidate.as_bytes()) {
                matched = Some(record);
            }
        }
        let Some(record) = matched else {
            return Err(Error::Unauthorized);
        };
        if let Some(expires) = &record.expires_at {
            if is_expired(expires) {
                return Err(Error::Unauthorized);
            }
        }
        let role = record
            .role
            .unwrap_or_else(|| Role::infer(&record.capabilities, &record.namespaces));
        role.validate_namespaces(&record.namespaces)
            .map_err(|_| Error::Unauthorized)?;
        Ok(Principal {
            role,
            client_id: record.client_id.clone(),
            namespaces: record.namespaces.clone(),
            capabilities: record
                .capabilities
                .iter()
                .copied()
                .filter(|&cap| role.allows_capability(cap))
                .collect(),
        })
    }

    fn persist(&self) -> Result<()> {
        let file = TokenFile {
            tokens: self.records.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&file)?;
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let tmp = parent.join(format!(
            ".tokens.json.{}.{}.tmp",
            std::process::id(),
            self.records.len()
        ));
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
        fs::rename(&tmp, &self.path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }
}

pub fn hash_token(plaintext: &str) -> String {
    blake3_hex(plaintext.as_bytes())
}

pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

pub fn authorize_namespace(principal: &Principal, namespace: Option<&str>) -> Result<()> {
    if let Some(ns) = namespace {
        if !principal.allows_namespace(ns) {
            return Err(Error::Unauthorized);
        }
    }
    Ok(())
}

pub fn require(principal: &Principal, capability: Capability) -> Result<()> {
    if principal.has(capability) {
        Ok(())
    } else {
        Err(Error::Unauthorized)
    }
}
