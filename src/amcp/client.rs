use zeroize::Zeroize;

use super::cell::{default_open, default_seal};
use super::constants::{EPOCH_SECS, OP_MINT, OP_NOOP, OP_PAIR, OP_SPEND, POINT_LEN, TOKEN_LEN};
use super::creds::{load_profile, save_profile, ProfileCreds, SpendToken};
use super::engine::{dh_shared, mint_mac};
use super::messages::{AmcpRequest, AmcpResponse};
use super::rng;
use super::state::current_epoch;
use super::transport::{AmcpTransport, HttpAmcpTransport, NoiseSpendTransport, SharedTransport};
use super::voprf::{compress_point, decompress_point, hash_to_group, unblind, verify_batch};
use crate::error::{Error, Result};

pub struct AmcpClient {
    pub creds: ProfileCreds,
    spend: SharedTransport,
    http: HttpAmcpTransport,
    epoch_secs: u64,
}

impl AmcpClient {
    pub fn from_store(store: &std::path::Path, profile: &str) -> Result<Self> {
        let creds = load_profile(store, profile)?;
        Self::from_creds(creds)
    }

    pub fn from_creds(creds: ProfileCreds) -> Result<Self> {
        let server_pk = rng::hex_decode_32(&creds.server_pk)?;
        let http = HttpAmcpTransport::new(creds.http_endpoint.clone(), server_pk)?;
        let spend: SharedTransport = if creds.noise_endpoint.is_empty() {
            std::sync::Arc::new(http.clone())
        } else {
            std::sync::Arc::new(NoiseSpendTransport {
                addr: creds.noise_endpoint.clone(),
                server_pk,
            })
        };
        Ok(Self {
            creds,
            spend,
            http,
            epoch_secs: EPOCH_SECS,
        })
    }

    pub fn set_epoch_secs(&mut self, epoch_secs: u64) {
        self.epoch_secs = epoch_secs.max(1);
    }

    pub async fn pair(
        http_endpoint: &str,
        server_pk: [u8; 32],
        invite_hex: &str,
        client_sk: [u8; 32],
        client_pk: [u8; 32],
    ) -> Result<AmcpResponse> {
        let http = HttpAmcpTransport::new(http_endpoint.to_string(), server_pk)?;
        let mut req = AmcpRequest::new(OP_PAIR);
        req.invite = Some(invite_hex.to_string());
        req.client_pk = Some(client_pk.to_vec());
        let _ = client_sk;
        let cell = default_seal(&req)?;
        let resp_cell = http.roundtrip(&cell).await?;
        default_open(&resp_cell)
    }

    pub async fn mint(&mut self, count: usize) -> Result<Vec<SpendToken>> {
        let epoch = current_epoch(self.epoch_secs);
        let mut blinds = Vec::new();
        let mut tokens = Vec::new();
        let mut blinded = Vec::new();
        for _ in 0..count {
            let t = rng::random_bytes::<TOKEN_LEN>()?;
            let r = super::voprf::random_scalar()?;
            let m = r * hash_to_group(&t);
            blinded.push(compress_point(&m).to_vec());
            blinds.push(r);
            tokens.push(t);
        }
        let mut req = AmcpRequest::new(OP_MINT);
        req.ns = self.creds.namespace.clone();
        req.cap = self.creds.cap.clone();
        req.epoch = epoch;
        req.blinded = blinded;
        let client_sk = rng::hex_decode_32(&self.creds.client_sk)?;
        let client_pk = rng::hex_decode_32(&self.creds.client_pk)?;
        let server_pk = rng::hex_decode_32(&self.creds.server_pk)?;
        req.client_pk = Some(client_pk.to_vec());
        let shared = dh_shared(&client_sk, &server_pk);
        req.mint_mac = Some(mint_mac(&shared, &req).to_vec());
        let cell = default_seal(&req)?;
        // Mint is authenticated; HTTP envelope is acceptable and Noise_IK is used by the TCP path.
        let resp_cell = self.http.roundtrip(&cell).await?;
        let resp: AmcpResponse = default_open(&resp_cell)?;
        if resp.status != super::constants::STATUS_OK {
            return Err(Error::Message("mint rejected".to_string()));
        }
        let pk = resp
            .pk
            .as_ref()
            .ok_or_else(|| Error::Message("mint missing pk".to_string()))?;
        let pk: [u8; POINT_LEN] = pk
            .as_slice()
            .try_into()
            .map_err(|_| Error::Message("invalid pk".to_string()))?;
        let proof = resp
            .proof
            .as_ref()
            .ok_or_else(|| Error::Message("mint missing DLEQ proof".to_string()))?;
        let mut blinded_pts = Vec::new();
        let mut evaluated_pts = Vec::new();
        for (m, z) in req.blinded.iter().zip(resp.evaluated.iter()) {
            let mb: [u8; 32] = m
                .as_slice()
                .try_into()
                .map_err(|_| Error::Message("bad M".to_string()))?;
            let zb: [u8; 32] = z
                .as_slice()
                .try_into()
                .map_err(|_| Error::Message("bad Z".to_string()))?;
            blinded_pts.push(decompress_point(&mb)?);
            evaluated_pts.push(decompress_point(&zb)?);
        }
        verify_batch(&pk, &blinded_pts, &evaluated_pts, proof)?;
        let mut out = Vec::new();
        for i in 0..tokens.len() {
            let n = unblind(&blinds[i], &evaluated_pts[i])?;
            out.push(SpendToken {
                t: tokens[i],
                n: compress_point(&n),
                epoch,
            });
            blinds[i].zeroize();
        }
        Ok(out)
    }

    pub async fn refresh_tokens(&mut self, store: &std::path::Path, quota: usize) -> Result<()> {
        let epoch = current_epoch(self.epoch_secs);
        self.creds
            .tokens
            .retain(|tok| tok.epoch == epoch || tok.epoch + 1 == epoch);
        if self.creds.tokens.len() < 2 {
            let minted = self.mint(quota).await?;
            self.creds.tokens.extend(minted);
        }
        rng::shuffle(&mut self.creds.tokens)?;
        save_profile(store, &self.creds)?;
        Ok(())
    }

    /// Pop and zeroize a token before any socket write (at-most-once).
    pub fn pop_token(&mut self) -> Result<SpendToken> {
        rng::shuffle(&mut self.creds.tokens)?;
        self.creds
            .tokens
            .pop()
            .ok_or_else(|| Error::Message("AMCP token pool exhausted".to_string()))
    }

    pub async fn spend(
        &mut self,
        mut request: AmcpRequest,
        token: SpendToken,
    ) -> Result<AmcpResponse> {
        request.op = OP_SPEND.to_string();
        request.ns = self.creds.namespace.clone();
        request.cap = self.creds.cap.clone();
        request.epoch = token.epoch;
        request.token = Some(token.t.to_vec());
        request.unblinded = Some(token.n.to_vec());
        let cell = default_seal(&request)?;
        let mut token = token;
        token.zeroize();
        let resp_cell = self.spend.roundtrip(&cell).await?;
        default_open(&resp_cell)
    }

    pub async fn spend_with_retry(
        &mut self,
        store: &std::path::Path,
        request: AmcpRequest,
        attempts: usize,
    ) -> Result<AmcpResponse> {
        let mut last_err = Error::Message("spend failed".to_string());
        for _ in 0..attempts.max(1) {
            if self.creds.tokens.is_empty() {
                self.refresh_tokens(store, super::constants::READ_QUOTA_PER_EPOCH)
                    .await?;
            }
            let token = self.pop_token()?;
            save_profile(store, &self.creds)?;
            match self.spend(request.clone(), token).await {
                Ok(resp) => return Ok(resp),
                Err(err) => last_err = err,
            }
        }
        Err(last_err)
    }

    pub async fn noop(&mut self, store: &std::path::Path) -> Result<AmcpResponse> {
        let mut req = AmcpRequest::new(OP_SPEND);
        req.tool = Some(OP_NOOP.to_string());
        self.spend_with_retry(store, req, 2).await
    }
}
