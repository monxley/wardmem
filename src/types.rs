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
