use crate::acl::{Capability, Principal, Role};
use crate::types::{OriginKind, TrustLevel};

pub fn assign_trust(
    origin: OriginKind,
    principal: &Principal,
    requested_verified: bool,
    injection_or_unicode: bool,
) -> TrustLevel {
    if principal.role == Role::ExternalAgent || origin.forces_quarantine() {
        return TrustLevel::Quarantined;
    }
    if requested_verified && principal.has(Capability::WriteVerified) {
        return TrustLevel::Verified;
    }
    if principal.has(Capability::Propose) || principal.has(Capability::WriteVerified) {
        if injection_or_unicode {
            return TrustLevel::Quarantined;
        }
        return TrustLevel::AgentDraft;
    }
    TrustLevel::Quarantined
}
