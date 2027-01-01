//! Compile-time feature gates and operator-facing rebuild hints.

use crate::error::{Error, Result};

pub const SYNC: bool = cfg!(feature = "sync");
pub const PRIVACY: bool = cfg!(feature = "privacy");
pub const ADVANCED: bool = cfg!(feature = "advanced");

pub fn require(enabled: bool, feature: &str, action: &str) -> Result<()> {
    if enabled {
        Ok(())
    } else {
        Err(Error::Message(format!(
            "{action} requires the `{feature}` Cargo feature; rebuild with `--features {feature}` (release binaries are built with --all-features)"
        )))
    }
}
