//! Multi-provider Oblivious HTTP relay selection and envelope helpers.

use serde::{Deserialize, Serialize};

#[cfg(feature = "advanced")]
use super::constants::CELL_SIZE;
#[cfg(feature = "advanced")]
use super::envelope::{HttpCall, HTTP_RESP_LEN};
use super::rng;
use crate::error::{Error, Result};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OhttpRelay {
    pub name: String,
    pub url: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OhttpConfig {
    pub relays: Vec<OhttpRelay>,
}

impl OhttpConfig {
    pub fn parse_list(values: &[String]) -> Result<Self> {
        let mut relays = Vec::new();
        for (idx, raw) in values.iter().enumerate() {
            let (name, url) = if let Some((name, url)) = raw.split_once('=') {
                (name.to_string(), url.to_string())
            } else {
                (format!("relay-{idx}"), raw.clone())
            };
            validate_relay_url(&url)?;
            relays.push(OhttpRelay { name, url });
        }
        Ok(Self { relays })
    }

    pub fn pick(&self) -> Result<&OhttpRelay> {
        if self.relays.is_empty() {
            return Err(Error::Message("no OHTTP relays configured".to_string()));
        }
        let idx = rng::random_inclusive(self.relays.len() - 1)?;
        Ok(&self.relays[idx])
    }

    pub fn providers(&self) -> &[OhttpRelay] {
        &self.relays
    }
}

pub fn validate_relay_url(url: &str) -> Result<()> {
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(Error::Message(
            "OHTTP relay URL must start with http:// or https://".to_string(),
        ));
    }
    if url.contains('@') {
        return Err(Error::Message(
            "OHTTP relay URL must not embed credentials".to_string(),
        ));
    }
    Ok(())
}

/// Encapsulate an AMCP cell for an untrusted OHTTP relay. The relay sees only ciphertext.
#[cfg(feature = "advanced")]
pub fn encapsulate_cell(server_pk: &[u8; 32], cell: &[u8]) -> Result<HttpCall> {
    if cell.len() != CELL_SIZE {
        return Err(Error::Message("cell length mismatch".to_string()));
    }
    HttpCall::new(server_pk, cell)
}

#[cfg(feature = "advanced")]
pub fn decapsulate_response(call: &HttpCall, envelope: &[u8]) -> Result<Vec<u8>> {
    if envelope.len() != HTTP_RESP_LEN {
        return Err(Error::Message("invalid OHTTP response length".to_string()));
    }
    call.open_response(envelope)
}

pub fn relay_sees_plaintext(relay_bytes: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return false;
    }
    relay_bytes
        .windows(needle.len())
        .any(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multi_provider_list_and_rejects_userinfo() {
        let cfg = OhttpConfig::parse_list(&[
            "alpha=http://127.0.0.1:8780/ohttp".to_string(),
            "https://relay.example.com/ohttp".to_string(),
        ])
        .unwrap();
        assert_eq!(cfg.relays.len(), 2);
        assert_eq!(cfg.relays[0].name, "alpha");
        assert!(validate_relay_url("http://user:pass@127.0.0.1/ohttp").is_err());
        assert!(cfg.pick().is_ok());
    }
}
