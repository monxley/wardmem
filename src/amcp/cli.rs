use std::path::{Path, PathBuf};
use std::time::Duration;

use super::client::AmcpClient;
use super::creds::{
    ensure_store_dir, generate_client_static, save_profile, validate_store_dir, ProfileCreds,
};
use super::rng;
use super::state::AmcpState;
use crate::error::{Error, Result};
use crate::path::validate_namespace;

pub fn parse_ttl(value: &str) -> Result<u64> {
    if let Some(mins) = value.strip_suffix('m') {
        let n: u64 = mins
            .parse()
            .map_err(|_| Error::Message(format!("invalid ttl {value}")))?;
        return Ok(n.saturating_mul(60));
    }
    if let Some(secs) = value.strip_suffix('s') {
        let n: u64 = secs
            .parse()
            .map_err(|_| Error::Message(format!("invalid ttl {value}")))?;
        return Ok(n);
    }
    value
        .parse()
        .map_err(|_| Error::Message(format!("invalid ttl {value}")))
}

pub fn parse_amcp_cap(value: &str) -> Result<String> {
    match value {
        "read" | "propose_diode" => Ok(value.to_string()),
        "propose" => Ok("propose_diode".to_string()),
        other => Err(Error::Message(format!("unknown AMCP capability {other}"))),
    }
}

pub fn invite(
    data_dir: &Path,
    namespace: &str,
    cap: &str,
    ttl: &str,
    http_endpoint: &str,
    noise_endpoint: &str,
) -> Result<String> {
    validate_namespace(namespace)?;
    let cap = parse_amcp_cap(cap)?;
    let state = AmcpState::open(data_dir)?;
    let invite = state.create_invite(namespace, &cap, parse_ttl(ttl)?)?;
    let uri = format!(
        "wardmem://pair?v=1&ns={namespace}&cap={cap}&invite={}&spk={}&http={}&noise={}",
        rng::hex_encode(&invite),
        rng::hex_encode(&state.noise_public),
        urlencoding_lite(http_endpoint),
        urlencoding_lite(noise_endpoint),
    );
    Ok(uri)
}

pub async fn connect(uri: &str, profile: &str, store: &Path) -> Result<()> {
    validate_store_dir(store)?;
    ensure_store_dir(store)?;
    let parsed = parse_pair_uri(uri)?;
    let (client_sk, client_pk) = generate_client_static()?;
    let resp = AmcpClient::pair(
        &parsed.http,
        parsed.server_pk,
        &parsed.invite,
        client_sk,
        client_pk,
    )
    .await?;
    if resp.status != super::constants::STATUS_OK {
        return Err(Error::Message("pairing rejected".to_string()));
    }
    let creds = ProfileCreds {
        profile: profile.to_string(),
        namespace: parsed.ns,
        cap: parsed.cap,
        http_endpoint: parsed.http,
        noise_endpoint: parsed.noise,
        server_pk: rng::hex_encode(&parsed.server_pk),
        client_sk: rng::hex_encode(&client_sk),
        client_pk: rng::hex_encode(&client_pk),
        tokens: Vec::new(),
    };
    save_profile(store, &creds)?;
    let mut sk = client_sk;
    zeroize::Zeroize::zeroize(&mut sk);
    Ok(())
}

pub async fn delegate(store: &Path, profile: &str, count: usize, cap: &str) -> Result<String> {
    validate_store_dir(store)?;
    let mut client = AmcpClient::from_store(store, profile)?;
    if parse_amcp_cap(cap)? != client.creds.cap && cap != "read" {
        return Err(Error::Message(
            "delegate cap must match the paired profile".to_string(),
        ));
    }
    client
        .refresh_tokens(store, super::constants::READ_QUOTA_PER_EPOCH)
        .await?;
    if client.creds.tokens.len() < count {
        let extra = client.mint(count - client.creds.tokens.len()).await?;
        client.creds.tokens.extend(extra);
    }
    let mut exported = Vec::new();
    for _ in 0..count {
        exported.push(client.pop_token()?);
    }
    save_profile(store, &client.creds)?;
    Ok(serde_json::to_string_pretty(&exported)?)
}

pub fn quarantine_reset(data_dir: &Path, namespace: &str) -> Result<()> {
    validate_namespace(namespace)?;
    let state = AmcpState::open(data_dir)?;
    state.set_quarantine(namespace, false)
}

struct PairUri {
    ns: String,
    cap: String,
    invite: String,
    server_pk: [u8; 32],
    http: String,
    noise: String,
}

fn parse_pair_uri(uri: &str) -> Result<PairUri> {
    let rest = uri
        .strip_prefix("wardmem://pair?")
        .ok_or_else(|| Error::Message("invalid pairing URI".to_string()))?;
    let mut ns = None;
    let mut cap = None;
    let mut invite = None;
    let mut spk = None;
    let mut http = None;
    let mut noise = None;
    for part in rest.split('&') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        match k {
            "ns" => ns = Some(v.to_string()),
            "cap" => cap = Some(v.to_string()),
            "invite" => invite = Some(v.to_string()),
            "spk" => spk = Some(v.to_string()),
            "http" => http = Some(urldecoding_lite(v)),
            "noise" => noise = Some(urldecoding_lite(v)),
            _ => {}
        }
    }
    Ok(PairUri {
        ns: ns.ok_or_else(|| Error::Message("pairing URI missing ns".to_string()))?,
        cap: parse_amcp_cap(
            &cap.ok_or_else(|| Error::Message("pairing URI missing cap".to_string()))?,
        )?,
        invite: invite.ok_or_else(|| Error::Message("pairing URI missing invite".to_string()))?,
        server_pk: rng::hex_decode_32(
            &spk.ok_or_else(|| Error::Message("pairing URI missing spk".to_string()))?,
        )?,
        http: http.unwrap_or_else(|| "http://127.0.0.1:8765/amcp".to_string()),
        noise: noise.unwrap_or_else(|| "127.0.0.1:8766".to_string()),
    })
}

fn urlencoding_lite(value: &str) -> String {
    value
        .replace('%', "%25")
        .replace(':', "%3A")
        .replace('/', "%2F")
}

fn urldecoding_lite(value: &str) -> String {
    value
        .replace("%2F", "/")
        .replace("%2f", "/")
        .replace("%3A", ":")
        .replace("%3a", ":")
        .replace("%25", "%")
}

pub fn default_store() -> PathBuf {
    std::env::var_os("WARDMEM_STORE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp/wardmem-amcp-store"))
}

#[allow(dead_code)]
fn _ttl_duration(secs: u64) -> Duration {
    Duration::from_secs(secs)
}
