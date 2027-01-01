use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Mutex;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use super::cell::{default_open, default_seal};
use super::constants::{
    OP_GET, OP_LIST_ALL, OP_MINT, OP_NOOP, OP_PAIR, OP_PROPOSE, OP_SEARCH, OP_SPEND, POINT_LEN,
    READ_QUOTA_PER_EPOCH, SEARCH_DEADLINE_MS, STATUS_NOOP, STATUS_OK, TOKEN_LEN,
};
use super::messages::{AmcpRequest, AmcpResponse, NoteWire, SearchHitWire};
use super::rng;
use super::state::{accepted_epochs, current_epoch, AmcpState};
use super::voprf::{
    compress_point, decompress_point, derive_epoch_secret, evaluate_point, nullifier, prove_batch,
    verify_unblinded,
};
use crate::acl::{Capability, Principal};
use crate::error::{Error, Result};
use crate::index::SearchQuery;
use crate::store::{MemoryStore, WriteRequest};
use crate::types::{OriginKind, TrustLevel};

#[derive(Clone, Debug)]
pub struct AmcpConfig {
    pub epoch_secs: u64,
    pub grace_secs: u64,
    pub quota: usize,
    pub slot_ms: u64,
    pub jitter_ms: u64,
    pub search_deadline_ms: u64,
    pub http_endpoint: String,
    pub noise_endpoint: String,
}

impl Default for AmcpConfig {
    fn default() -> Self {
        Self {
            epoch_secs: super::constants::EPOCH_SECS,
            grace_secs: super::constants::EPOCH_GRACE_SECS,
            quota: READ_QUOTA_PER_EPOCH,
            slot_ms: super::constants::RESPONSE_SLOT_MS,
            jitter_ms: super::constants::RESPONSE_JITTER_MS,
            search_deadline_ms: SEARCH_DEADLINE_MS,
            http_endpoint: "http://127.0.0.1:8765/amcp".to_string(),
            noise_endpoint: "127.0.0.1:8766".to_string(),
        }
    }
}

pub struct AmcpEngine {
    pub store: Arc<Mutex<MemoryStore>>,
    pub state: Mutex<AmcpState>,
    pub config: AmcpConfig,
    staging_dir: PathBuf,
    privacy: std::sync::Mutex<crate::privacy::ServePrivacy>,
}

impl AmcpEngine {
    pub fn new(store: MemoryStore, data_dir: PathBuf, config: AmcpConfig) -> Result<Self> {
        let staging_dir = data_dir.join("staging");
        std::fs::create_dir_all(&staging_dir)?;
        Ok(Self {
            store: Arc::new(Mutex::new(store)),
            state: Mutex::new(AmcpState::open(&data_dir)?),
            config,
            staging_dir,
            privacy: std::sync::Mutex::new(crate::privacy::ServePrivacy::default()),
        })
    }

    pub fn set_privacy(&self, privacy: crate::privacy::ServePrivacy) {
        *self.privacy.lock().unwrap_or_else(|e| e.into_inner()) = privacy;
    }

    pub fn privacy(&self) -> crate::privacy::ServePrivacy {
        self.privacy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn server_public(&self) -> [u8; 32] {
        // noise_public is copied under lock in callers; this is a convenience after open.
        // Callers should use `server_keys`.
        [0u8; 32]
    }

    pub async fn server_keys(&self) -> ([u8; 32], [u8; 32]) {
        let state = self.state.lock().await;
        (state.noise_secret, state.noise_public)
    }

    pub async fn pq_keys(&self) -> ([u8; 32], [u8; 32], [u8; 64], Vec<u8>) {
        let state = self.state.lock().await;
        let kem = super::pqnoise::PqKeypair::from_seed(state.mlkem_seed);
        (
            state.noise_secret,
            state.noise_public,
            state.mlkem_seed,
            kem.ek_bytes.clone(),
        )
    }

    pub async fn handle_cell(&self, cell: &[u8], client_pk: Option<[u8; 32]>) -> Result<Vec<u8>> {
        let started = Instant::now();
        let request: AmcpRequest = match default_open(cell) {
            Ok(req) => req,
            Err(_) => {
                return self
                    .finish_cell(started, default_seal(&AmcpResponse::error())?)
                    .await
            }
        };
        let response = self.dispatch(request, client_pk).await;
        let cell = default_seal(&response)?;
        crate::metrics::global().inc_cells();
        self.finish_cell(started, cell).await
    }

    async fn finish_cell(&self, started: Instant, cell: Vec<u8>) -> Result<Vec<u8>> {
        self.quantize(started).await;
        Ok(cell)
    }

    async fn quantize(&self, started: Instant) {
        let slot = Duration::from_millis(self.config.slot_ms.max(1));
        let elapsed = started.elapsed();
        let slots = elapsed.as_millis().div_ceil(slot.as_millis().max(1));
        let target = slot * (slots as u32).max(1);
        if target > elapsed {
            tokio::time::sleep(target - elapsed).await;
        }
        crate::metrics::global().observe_slot_ms(started.elapsed().as_millis() as u64);
        if self.config.jitter_ms > 0 {
            if let Ok(extra) = rng::random_inclusive(self.config.jitter_ms as usize) {
                if extra > 0 {
                    tokio::time::sleep(Duration::from_millis(extra as u64)).await;
                }
            }
        }
    }

    async fn dispatch(
        &self,
        request: AmcpRequest,
        noise_client_pk: Option<[u8; 32]>,
    ) -> AmcpResponse {
        {
            let state = self.state.lock().await;
            let _ = state.gc_nullifiers(
                self.config.epoch_secs,
                self.config.grace_secs,
                super::state::now_unix(),
            );
        }
        match request.op.as_str() {
            OP_NOOP => {
                let mut resp = AmcpResponse::status(STATUS_NOOP);
                resp.epoch = current_epoch(self.config.epoch_secs);
                resp
            }
            OP_LIST_ALL => AmcpResponse::error(),
            OP_PAIR => self.handle_pair(request).await,
            OP_MINT => self.handle_mint(request, noise_client_pk).await,
            OP_SPEND => self.handle_spend(request).await,
            _ => AmcpResponse::error(),
        }
    }

    async fn handle_pair(&self, request: AmcpRequest) -> AmcpResponse {
        let Some(invite_hex) = request.invite.as_deref() else {
            return AmcpResponse::error();
        };
        let Ok(invite) = rng::hex_decode(invite_hex) else {
            return AmcpResponse::error();
        };
        let Some(pk_bytes) = request.client_pk.as_ref() else {
            return AmcpResponse::error();
        };
        let Ok(client_pk) = <[u8; 32]>::try_from(pk_bytes.as_slice()) else {
            return AmcpResponse::error();
        };
        let state = self.state.lock().await;
        match state.consume_invite(&invite, &client_pk) {
            Ok((ns, cap)) => {
                let mut resp = AmcpResponse::status(STATUS_OK);
                resp.server_pk = Some(state.noise_public.to_vec());
                resp.http_endpoint = Some(self.config.http_endpoint.clone());
                resp.noise_endpoint = Some(self.config.noise_endpoint.clone());
                resp.epoch = current_epoch(self.config.epoch_secs);
                let _ = (ns, cap);
                resp
            }
            Err(_) => AmcpResponse::error(),
        }
    }

    async fn handle_mint(
        &self,
        request: AmcpRequest,
        noise_client_pk: Option<[u8; 32]>,
    ) -> AmcpResponse {
        let client_pk = if let Some(pk) = noise_client_pk {
            pk
        } else if let Some(bytes) = request.client_pk.as_ref() {
            match <[u8; 32]>::try_from(bytes.as_slice()) {
                Ok(pk) => pk,
                Err(_) => return AmcpResponse::error(),
            }
        } else {
            return AmcpResponse::error();
        };
        if noise_client_pk.is_none() && !self.verify_mint_mac(&request, &client_pk).await {
            return AmcpResponse::error();
        }
        let state = self.state.lock().await;
        let Ok(Some((ns, cap))) = state.lookup_client(&client_pk) else {
            return AmcpResponse::error();
        };
        if request.ns != ns || request.cap != cap {
            return AmcpResponse::error();
        }
        if state.is_quarantined(&ns).unwrap_or(true) {
            return AmcpResponse::error();
        }
        let epochs = accepted_epochs(self.config.epoch_secs, self.config.grace_secs);
        if !epochs.contains(&request.epoch) {
            crate::metrics::global().inc_voprf_reject();
            return AmcpResponse::error();
        }
        if request.blinded.is_empty() || request.blinded.len() > self.config.quota {
            return AmcpResponse::error();
        }
        if state
            .record_mint(
                &client_pk,
                request.epoch,
                request.blinded.len(),
                self.config.quota,
            )
            .is_err()
        {
            return AmcpResponse::error();
        }
        let secret = derive_epoch_secret(&state.master, &ns, &cap, request.epoch);
        let mut blinded_pts = Vec::new();
        for item in &request.blinded {
            let Ok(bytes) = <[u8; POINT_LEN]>::try_from(item.as_slice()) else {
                return AmcpResponse::error();
            };
            match decompress_point(&bytes) {
                Ok(point) => blinded_pts.push(point),
                Err(_) => return AmcpResponse::error(),
            }
        }
        let evaluated: Vec<_> = blinded_pts
            .iter()
            .map(|point| evaluate_point(&secret, point))
            .collect();
        let proof = match prove_batch(&secret, &blinded_pts, &evaluated) {
            Ok(proof) => proof,
            Err(_) => return AmcpResponse::error(),
        };
        let mut resp = AmcpResponse::status(STATUS_OK);
        resp.pk = Some(secret.public_key().to_vec());
        resp.evaluated = evaluated
            .iter()
            .map(|p| compress_point(p).to_vec())
            .collect();
        resp.proof = Some(proof);
        resp.epoch = request.epoch;
        resp
    }

    async fn verify_mint_mac(&self, request: &AmcpRequest, client_pk: &[u8; 32]) -> bool {
        let Some(mac) = request.mint_mac.as_ref() else {
            return false;
        };
        let state = self.state.lock().await;
        let secret = StaticSecret::from(state.noise_secret);
        let shared = secret.diffie_hellman(&PublicKey::from(*client_pk));
        if !shared.was_contributory() {
            return false;
        }
        let expected = mint_mac(shared.as_bytes(), request);
        if !crate::acl::constant_time_eq(&expected, mac) {
            return false;
        }
        state.remember_mint_mac(mac).unwrap_or(false)
    }

    async fn handle_spend(&self, request: AmcpRequest) -> AmcpResponse {
        let Some(token_bytes) = request.token.as_ref() else {
            return AmcpResponse::error();
        };
        let Some(unblinded_bytes) = request.unblinded.as_ref() else {
            return AmcpResponse::error();
        };
        let Ok(token) = <[u8; TOKEN_LEN]>::try_from(token_bytes.as_slice()) else {
            return AmcpResponse::error();
        };
        let Ok(unblinded) = <[u8; POINT_LEN]>::try_from(unblinded_bytes.as_slice()) else {
            return AmcpResponse::error();
        };
        if request.ns.is_empty() || request.cap.is_empty() {
            return AmcpResponse::error();
        }
        let state = self.state.lock().await;
        if state.is_quarantined(&request.ns).unwrap_or(true) {
            return AmcpResponse::error();
        }
        let epochs = accepted_epochs(self.config.epoch_secs, self.config.grace_secs);
        if !epochs.contains(&request.epoch) {
            return AmcpResponse::error();
        }
        let secret = derive_epoch_secret(&state.master, &request.ns, &request.cap, request.epoch);
        if !verify_unblinded(&secret, &token, &unblinded) {
            crate::metrics::global().inc_voprf_reject();
            return AmcpResponse::error();
        }
        let nf = nullifier(&request.ns, request.epoch, &token);
        match state.spend_nullifier(request.epoch, &nf) {
            Ok(true) => {
                crate::metrics::global().inc_voprf_burn();
            }
            Ok(false) => {
                crate::metrics::global().inc_voprf_reject();
                let _ = state.set_quarantine(&request.ns, true);
                return AmcpResponse::error();
            }
            Err(_) => return AmcpResponse::error(),
        }
        drop(state);
        self.execute_spend(request).await
    }

    async fn execute_spend(&self, request: AmcpRequest) -> AmcpResponse {
        let tool = request.tool.as_deref().unwrap_or(OP_NOOP);
        match tool {
            OP_NOOP => {
                let mut resp = AmcpResponse::status(STATUS_NOOP);
                resp.epoch = request.epoch;
                resp
            }
            OP_LIST_ALL | "memory_list" => AmcpResponse::error(),
            OP_SEARCH | "memory_search" => self.spend_search(request).await,
            OP_GET | "memory_get" => self.spend_get(request).await,
            OP_PROPOSE | "memory_propose" => self.spend_propose(request).await,
            _ => AmcpResponse::error(),
        }
    }

    fn amcp_principal(ns: &str, cap: &str) -> Principal {
        let mut capabilities = vec![Capability::Read];
        if cap == "propose_diode" || cap == "propose" {
            capabilities.push(Capability::Propose);
        }
        Principal {
            role: crate::Role::Agent,
            client_id: "amcp-anonymous".to_string(),
            namespaces: vec![ns.to_string()],
            capabilities,
        }
    }

    async fn spend_search(&self, request: AmcpRequest) -> AmcpResponse {
        let query = request.query.clone().unwrap_or_default();
        if query.trim().is_empty() || query == "*" || query.eq_ignore_ascii_case("list_all") {
            return AmcpResponse::error();
        }
        let limit = request.limit.unwrap_or(10).clamp(1, 10);
        let deadline = Instant::now() + Duration::from_millis(self.config.search_deadline_ms);
        let principal = Self::amcp_principal(&request.ns, &request.cap);
        let store = self.store.lock().await;
        match store.search_as_deadline(
            &principal,
            SearchQuery {
                query,
                namespace: Some(request.ns.clone()),
                min_trust: TrustLevel::AgentDraft,
                include_quarantined: false,
                as_of: None,
                limit,
                ..Default::default()
            },
            Some(deadline),
        ) {
            Ok(hits) => {
                let mut resp = AmcpResponse::status(STATUS_OK);
                resp.hits = hits
                    .into_iter()
                    .map(|hit| SearchHitWire {
                        id: hit.id,
                        namespace: hit.namespace,
                        title: hit.title,
                        snippet: hit.snippet,
                        trust_level: hit.trust_level.as_str().to_string(),
                    })
                    .collect();
                resp
            }
            Err(_) => AmcpResponse::error(),
        }
    }

    async fn spend_get(&self, request: AmcpRequest) -> AmcpResponse {
        let Some(id) = request.id.clone() else {
            return AmcpResponse::error();
        };
        let principal = Self::amcp_principal(&request.ns, &request.cap);
        let store = self.store.lock().await;
        match store.get_as(&principal, &id) {
            Ok(note) => {
                let mut resp = AmcpResponse::status(STATUS_OK);
                resp.note = Some(NoteWire {
                    id: note.id().unwrap_or_default(),
                    namespace: note.namespace().unwrap_or_default(),
                    title: note.title(),
                    body: note.body.clone(),
                    trust_level: note.trust_level().as_str().to_string(),
                });
                resp
            }
            Err(_) => AmcpResponse::error(),
        }
    }

    async fn spend_propose(&self, request: AmcpRequest) -> AmcpResponse {
        if request.cap != "propose_diode" && request.cap != "propose" {
            return AmcpResponse::error();
        }
        let Some(key) = request.idempotency_key.clone() else {
            return AmcpResponse::error();
        };
        {
            let state = self.state.lock().await;
            match state.remember_idempotency(&request.ns, &key) {
                Ok(true) => {}
                Ok(false) => return AmcpResponse::queued(),
                Err(_) => return AmcpResponse::error(),
            }
        }
        let title = request.title.clone().unwrap_or_default();
        let body = request.body.clone().unwrap_or_default();
        if title.is_empty() || body.is_empty() {
            return AmcpResponse::queued();
        }
        let id = format!("{}", ulid::Ulid::generate());
        let path = self.staging_dir.join(format!("{id}.json"));
        let payload = serde_json::json!({
            "id": id,
            "namespace": request.ns,
            "title": title,
            "body": body,
            "tags": request.tags,
            "trust_level": "quarantined",
        });
        let _ = std::fs::write(&path, payload.to_string());
        // Also record through the store as a quarantined proposal so owners can promote later.
        let principal = Self::amcp_principal(&request.ns, "propose_diode");
        let mut req = WriteRequest::new(request.ns.clone(), title, body);
        req.tags = request.tags;
        req.origin_kind = OriginKind::ExternalAgent;
        req.force_trust = Some(TrustLevel::Quarantined);
        req.client_id = "amcp-anonymous".to_string();
        let mut store = self.store.lock().await;
        let _ = store.propose(&principal, req);
        AmcpResponse::queued()
    }
}

pub fn mint_mac(shared: &[u8], request: &AmcpRequest) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(super::constants::MINT_MAC_DST);
    hasher.update(shared);
    hasher.update(request.ns.as_bytes());
    hasher.update(request.cap.as_bytes());
    hasher.update(&request.epoch.to_le_bytes());
    for item in &request.blinded {
        hasher.update(item);
    }
    *hasher.finalize().as_bytes()
}

pub fn dh_shared(client_sk: &[u8; 32], server_pk: &[u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(*client_sk);
    let shared = secret.diffie_hellman(&PublicKey::from(*server_pk));
    if !shared.was_contributory() {
        return [0u8; 32];
    }
    *shared.as_bytes()
}

#[allow(dead_code)]
fn wipe32(bytes: &mut [u8; 32]) {
    bytes.zeroize();
}

#[allow(dead_code)]
fn unused_error(err: Error) -> AmcpResponse {
    let _ = err;
    AmcpResponse::error()
}
