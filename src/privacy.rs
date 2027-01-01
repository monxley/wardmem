//! Privacy transport flags for `wardmem serve`.

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::features;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServePrivacy {
    pub ohttp_relays: Vec<String>,
    pub tor_socks: Option<String>,
    pub poisson_mean: f64,
    pub poisson_zero_ms: bool,
    pub pqnoise: bool,
}

impl Default for ServePrivacy {
    fn default() -> Self {
        Self {
            ohttp_relays: Vec::new(),
            tor_socks: None,
            poisson_mean: 1.0,
            poisson_zero_ms: false,
            pqnoise: false,
        }
    }
}

impl ServePrivacy {
    pub fn parse(
        ohttp_relays: &[String],
        tor_socks: Option<&str>,
        poisson_mean: f64,
        poisson_zero_ms: bool,
        pqnoise: bool,
    ) -> Result<Self> {
        let privacy_requested = !ohttp_relays.is_empty()
            || tor_socks.is_some()
            || poisson_zero_ms
            || (poisson_mean - 1.0).abs() > f64::EPSILON;
        if privacy_requested {
            features::require(
                features::PRIVACY,
                "privacy",
                "an OHTTP, Tor, or Poisson multiplexer flag",
            )?;
        }
        if pqnoise {
            features::require(features::ADVANCED, "advanced", "--pqnoise")?;
        }

        #[cfg(feature = "privacy")]
        {
            let _ = crate::amcp::ohttp::OhttpConfig::parse_list(ohttp_relays)?;
            if let Some(socks) = tor_socks {
                let _ = crate::amcp::tor::parse_socks5(socks)?;
            }
            let _ = crate::amcp::poisson::PoissonConfig {
                mean_cells_per_sec: poisson_mean,
                deterministic_zero_ms: poisson_zero_ms,
            };
        }

        #[cfg(not(feature = "privacy"))]
        {
            let _ = (ohttp_relays, tor_socks, poisson_mean, poisson_zero_ms);
        }

        if pqnoise && !features::ADVANCED {
            return Err(Error::Message(
                "--pqnoise requires the `advanced` Cargo feature".to_string(),
            ));
        }

        Ok(Self {
            ohttp_relays: ohttp_relays.to_vec(),
            tor_socks: tor_socks.map(ToOwned::to_owned),
            poisson_mean,
            poisson_zero_ms,
            pqnoise,
        })
    }
}
