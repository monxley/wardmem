use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// Trust ranking used by `min_trust` filters: quarantined < agent_draft < verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustLevel {
    Quarantined,
    AgentDraft,
    Verified,
}

impl TrustLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Quarantined => "quarantined",
            Self::AgentDraft => "agent_draft",
            Self::Verified => "verified",
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "quarantined" => Ok(Self::Quarantined),
            "agent_draft" => Ok(Self::AgentDraft),
            "verified" => Ok(Self::Verified),
            other => Err(Error::InvalidTrust(other.to_string())),
        }
    }

    pub fn meets_min(self, min: Self) -> bool {
        self >= min
    }
}

impl Default for TrustLevel {
    fn default() -> Self {
        Self::Quarantined
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginKind {
    Owner,
    Agent,
    Web,
    Email,
    ExternalAgent,
    ManualEdit,
    Imported,
}

impl OriginKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Agent => "agent",
            Self::Web => "web",
            Self::Email => "email",
            Self::ExternalAgent => "external_agent",
            Self::ManualEdit => "manual_edit",
            Self::Imported => "imported",
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "owner" => Ok(Self::Owner),
            "agent" => Ok(Self::Agent),
            "web" => Ok(Self::Web),
            "email" => Ok(Self::Email),
            "external_agent" => Ok(Self::ExternalAgent),
            "manual_edit" => Ok(Self::ManualEdit),
            "imported" => Ok(Self::Imported),
            other => Err(Error::InvalidOrigin(other.to_string())),
        }
    }

    /// Remote, web, email, and third-party agent content stays quarantined until promote.
    pub fn forces_quarantine(self) -> bool {
        matches!(self, Self::Web | Self::Email | Self::ExternalAgent)
    }
}

impl Default for OriginKind {
    fn default() -> Self {
        Self::ExternalAgent
    }
}

pub fn default_trust_for_origin(origin: OriginKind, requested: Option<TrustLevel>) -> TrustLevel {
    if origin.forces_quarantine() {
        return TrustLevel::Quarantined;
    }
    requested.unwrap_or(TrustLevel::Quarantined)
}

/// Authority lattice: `user_verified > signed_external > multi_agent_quorum > single_agent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Authority {
    SingleAgent,
    MultiAgentQuorum,
    SignedExternal,
    UserVerified,
}

impl Authority {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SingleAgent => "single_agent",
            Self::MultiAgentQuorum => "multi_agent_quorum",
            Self::SignedExternal => "signed_external",
            Self::UserVerified => "user_verified",
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "single_agent" => Ok(Self::SingleAgent),
            "multi_agent_quorum" => Ok(Self::MultiAgentQuorum),
            "signed_external" => Ok(Self::SignedExternal),
            "user_verified" => Ok(Self::UserVerified),
            other => Err(Error::Message(format!("invalid authority '{other}'"))),
        }
    }

    pub fn from_write(trust: TrustLevel, origin: OriginKind, principal_owner: bool) -> Self {
        if trust == TrustLevel::Verified && (principal_owner || origin == OriginKind::Owner) {
            return Self::UserVerified;
        }
        match origin {
            OriginKind::Owner | OriginKind::ManualEdit => Self::UserVerified,
            OriginKind::Imported => Self::SignedExternal,
            OriginKind::Agent => Self::SingleAgent,
            OriginKind::Web | OriginKind::Email | OriginKind::ExternalAgent => Self::SingleAgent,
        }
    }
}

impl Default for Authority {
    fn default() -> Self {
        Self::SingleAgent
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BeliefState {
    Active,
    Conflict,
    Retracted,
    Quarantined,
    Consolidated,
    Proposed,
}

impl BeliefState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Conflict => "CONFLICT",
            Self::Retracted => "RETRACTED",
            Self::Quarantined => "QUARANTINED",
            Self::Consolidated => "CONSOLIDATED",
            Self::Proposed => "PROPOSED",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value {
            "CONFLICT" | "conflict" => Self::Conflict,
            "RETRACTED" | "retracted" => Self::Retracted,
            "QUARANTINED" | "quarantined" => Self::Quarantined,
            "CONSOLIDATED" | "consolidated" => Self::Consolidated,
            "PROPOSED" | "proposed" => Self::Proposed,
            _ => Self::Active,
        }
    }
}

impl Default for BeliefState {
    fn default() -> Self {
        Self::Active
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryPhase {
    Episodic,
    Semantic,
    Pinned,
}

impl MemoryPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Episodic => "episodic",
            Self::Semantic => "semantic",
            Self::Pinned => "pinned",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value {
            "semantic" => Self::Semantic,
            "pinned" | "PINNED" => Self::Pinned,
            _ => Self::Episodic,
        }
    }

    pub fn decay(self) -> f64 {
        match self {
            Self::Pinned => 0.0,
            Self::Episodic | Self::Semantic => 0.5,
        }
    }
}

impl Default for MemoryPhase {
    fn default() -> Self {
        Self::Episodic
    }
}

pub fn source_kind_for_origin(origin: OriginKind) -> &'static str {
    origin.as_str()
}

pub fn taint_for_origin(origin: OriginKind) -> bool {
    matches!(
        origin,
        OriginKind::Web | OriginKind::Email | OriginKind::ExternalAgent
    )
}
