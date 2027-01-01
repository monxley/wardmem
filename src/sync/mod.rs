//! E2EE namespace delta-sync over the bi-temporal BLAKE3 Merkle-DAG.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::time::timeout;
use zeroize::Zeroize;

#[cfg(feature = "advanced")]
use crate::amcp::pqnoise;
use crate::engine::temporal::merkle_root;
use crate::epoch::{current_epoch, epoch_accepted, now_unix};
use crate::error::{Error, Result};
use crate::features;
use crate::metrics;
use crate::path::validate_namespace;
use crate::rng;
use crate::store::MemoryStore;

const SYNC_DST: &[u8] = b"wardmem-sync-e2ee-v4";
const EPOCH_SECS: u64 = 600;
const MAX_SYNC_FRAME: usize = 1024 * 1024;
const SYNC_READ_TIMEOUT: Duration = Duration::from_secs(30);
const SYNC_VERSION_CLASSICAL: u8 = 1;
const SYNC_VERSION_PQ: u8 = 2;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DagMeta {
    pub id: String,
    pub dag_hash: String,
    pub parent_hashes: Vec<String>,
    pub path: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SyncMsg {
    op: String,
    #[serde(default)]
    namespace: String,
    #[serde(default)]
    epoch: u64,
    #[serde(default)]
    heads: Vec<String>,
    #[serde(default)]
    inventory: Vec<DagMeta>,
    #[serde(default)]
    want: Vec<String>,
    #[serde(default)]
    nodes: Vec<SyncNode>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SyncNode {
    meta: DagMeta,
    markdown: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncReport {
    pub namespace: String,
    pub pulled: usize,
    pub pushed: usize,
    pub local_head: String,
    pub remote_head: String,
    pub lag: usize,
}

pub fn key_path(data_dir: &Path, namespace: &str) -> PathBuf {
    data_dir.join("sync").join(format!("{namespace}.key"))
}

pub fn author_key_path(data_dir: &Path, namespace: &str) -> PathBuf {
    data_dir.join("sync").join(format!("{namespace}.author"))
}

pub fn load_or_create_author(data_dir: &Path, namespace: &str) -> Result<[u8; 32]> {
    validate_namespace(namespace)?;
    let dir = data_dir.join("sync");
    fs::create_dir_all(&dir)?;
    let path = author_key_path(data_dir, namespace);
    if path.exists() {
        let bytes = fs::read(&path)?;
        if bytes.len() != 32 {
            return Err(Error::Message("invalid sync author key length".to_string()));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        return Ok(key);
    }
    let mut key = [0u8; 32];
    rng::fill(&mut key)?;
    fs::write(&path, key)?;
    crate::fsutil::set_private(&path)?;
    Ok(key)
}

fn sign_sync_hello(
    author_sk: &[u8; 32],
    namespace: &str,
    nonce: &[u8; 16],
) -> Result<([u8; 32], [u8; 64])> {
    use ed25519_dalek::{Signer, SigningKey};
    let signing = SigningKey::from_bytes(author_sk);
    let verifying = signing.verifying_key();
    let mut msg = Vec::from(b"wardmem-sync1-author" as &[u8]);
    msg.extend_from_slice(namespace.as_bytes());
    msg.extend_from_slice(nonce);
    let sig = signing.sign(&msg);
    Ok((verifying.to_bytes(), sig.to_bytes()))
}

fn verify_sync_hello(
    author_pk: &[u8; 32],
    signature: &[u8; 64],
    namespace: &str,
    nonce: &[u8; 16],
) -> Result<()> {
    use ed25519_dalek::{Signature, VerifyingKey};
    let vk = VerifyingKey::from_bytes(author_pk)
        .map_err(|_| Error::Message("invalid sync author public key".to_string()))?;
    let sig = Signature::from_bytes(signature);
    let mut msg = Vec::from(b"wardmem-sync1-author" as &[u8]);
    msg.extend_from_slice(namespace.as_bytes());
    msg.extend_from_slice(nonce);
    vk.verify_strict(&msg, &sig)
        .map_err(|_| Error::Message("sync author signature rejected".to_string()))
}

pub fn load_or_create_key(data_dir: &Path, namespace: &str) -> Result<[u8; 32]> {
    validate_namespace(namespace)?;
    let dir = data_dir.join("sync");
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    let path = key_path(data_dir, namespace);
    if path.exists() {
        let bytes = fs::read(&path)?;
        if bytes.len() != 32 {
            return Err(Error::Message("invalid sync key length".to_string()));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        return Ok(key);
    }
    let mut key = [0u8; 32];
    rng::fill(&mut key)?;
    fs::write(&path, key)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(key)
}

pub fn inventory(store: &MemoryStore, namespace: &str) -> Result<Vec<DagMeta>> {
    validate_namespace(namespace)?;
    let mut out = Vec::new();
    for note in store.indexed_notes()? {
        if note.namespace != namespace {
            continue;
        }
        let Some(dag_hash) = note.dag_hash.clone() else {
            continue;
        };
        out.push(DagMeta {
            id: note.id,
            dag_hash,
            parent_hashes: note.parent_hashes,
            path: note.path,
        });
    }
    out.sort_by(|a, b| a.dag_hash.cmp(&b.dag_hash));
    Ok(out)
}

pub fn dag_heads(nodes: &[DagMeta]) -> Vec<String> {
    let parents: HashSet<&str> = nodes
        .iter()
        .flat_map(|node| node.parent_hashes.iter().map(String::as_str))
        .collect();
    let mut heads: Vec<String> = nodes
        .iter()
        .filter(|node| !parents.contains(node.dag_hash.as_str()))
        .map(|node| node.dag_hash.clone())
        .collect();
    heads.sort();
    heads.dedup();
    heads
}

pub fn missing_nodes(local: &[DagMeta], remote: &[DagMeta]) -> Vec<DagMeta> {
    let have: HashSet<&str> = local.iter().map(|n| n.dag_hash.as_str()).collect();
    remote
        .iter()
        .filter(|node| !have.contains(node.dag_hash.as_str()))
        .cloned()
        .collect()
}

pub fn namespace_head(nodes: &[DagMeta]) -> String {
    let hashes: Vec<String> = nodes.iter().map(|n| n.dag_hash.clone()).collect();
    merkle_root(&hashes)
}

pub async fn listen(
    store: MemoryStore,
    data_dir: PathBuf,
    namespace: String,
    bind: SocketAddr,
    pq: bool,
) -> Result<()> {
    if pq {
        features::require(features::ADVANCED, "advanced", "PQNoise sync")?;
    }
    if !bind.ip().is_loopback() {
        return Err(Error::Message(
            "refusing non-loopback sync bind address".to_string(),
        ));
    }
    let key = load_or_create_key(&data_dir, &namespace)?;
    let author = load_or_create_author(&data_dir, &namespace)?;
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|err| Error::Message(err.to_string()))?;
    let store = Arc::new(Mutex::new(store));
    loop {
        let (stream, _) = listener
            .accept()
            .await
            .map_err(|err| Error::Message(err.to_string()))?;
        let store = store.clone();
        let namespace = namespace.clone();
        tokio::spawn(async move {
            let _ = serve_peer(store, &namespace, key, author, stream, pq).await;
        });
    }
}

pub async fn pull(
    store: &mut MemoryStore,
    data_dir: &Path,
    namespace: &str,
    peer: SocketAddr,
    pq: bool,
) -> Result<SyncReport> {
    if pq {
        features::require(features::ADVANCED, "advanced", "PQNoise sync")?;
    }
    let key = load_or_create_key(data_dir, namespace)?;
    let author = load_or_create_author(data_dir, namespace)?;
    let mut stream = TcpStream::connect(peer)
        .await
        .map_err(|err| Error::Message(err.to_string()))?;
    let mut session = client_handshake(&mut stream, &key, &author, namespace, pq).await?;
    let result = run_client(store, namespace, &mut stream, &mut session).await;
    session_zeroize(session);
    match result {
        Ok(report) => {
            metrics::global().inc_sync_ok();
            metrics::global().set_sync_lag(report.lag as u64);
            Ok(report)
        }
        Err(err) => {
            metrics::global().inc_sync_fail();
            Err(err)
        }
    }
}

struct Session {
    send: [u8; 32],
    recv: [u8; 32],
    send_seq: FrameSeq,
    recv_seq: FrameSeq,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.send.zeroize();
        self.recv.zeroize();
    }
}

#[derive(Clone, Copy)]
struct PqSessionMaterial {
    send: [u8; 32],
    recv: [u8; 32],
    transcript: [u8; 32],
}

#[derive(Clone, Copy)]
pub(crate) struct FrameSeq {
    seq: u64,
    direction: u8,
    version: u8,
}

impl FrameSeq {
    pub(crate) fn new(direction: u8, version: u8) -> Self {
        Self {
            seq: 0,
            direction,
            version,
        }
    }
}

fn session_zeroize(session: Session) {
    drop(session);
}

async fn client_handshake(
    stream: &mut TcpStream,
    ns_key: &[u8; 32],
    author_sk: &[u8; 32],
    namespace: &str,
    pq: bool,
) -> Result<Session> {
    let nonce = rng::random_bytes::<16>()?;
    let mut hello = Vec::from(if pq {
        b"PQSYN" as &[u8]
    } else {
        b"SYNC1" as &[u8]
    });
    hello.extend_from_slice(&nonce);
    let (author_pk, signature) = sign_sync_hello(author_sk, namespace, &nonce)?;
    hello.extend_from_slice(&author_pk);
    hello.extend_from_slice(&signature);
    write_raw(stream, &hello).await?;
    if pq {
        #[cfg(feature = "advanced")]
        {
            let offer = read_raw(stream).await?;
            if offer.len() != 32 + crate::amcp::constants::MLKEM768_EK_LEN {
                return Err(Error::Message("invalid PQNoise sync offer".to_string()));
            }
            let mut server_pk = [0u8; 32];
            server_pk.copy_from_slice(&offer[..32]);
            let keys = pqnoise::initiator_handshake(stream, &server_pk, &offer[32..]).await?;
            return Ok(derive_session(
                ns_key,
                &nonce,
                true,
                Some(PqSessionMaterial {
                    send: keys.send,
                    recv: keys.recv,
                    transcript: keys.transcript,
                }),
            ));
        }
        #[cfg(not(feature = "advanced"))]
        {
            let _ = stream;
            return Err(Error::Message(
                "PqRequiredButUnavailable: PQNoise sync requires the `advanced` feature"
                    .to_string(),
            ));
        }
    }
    Ok(derive_session(ns_key, &nonce, true, None))
}

async fn serve_peer(
    store: Arc<Mutex<MemoryStore>>,
    namespace: &str,
    key: [u8; 32],
    _author: [u8; 32],
    mut stream: TcpStream,
    pq: bool,
) -> Result<()> {
    let hello = read_raw(&mut stream).await?;
    if hello.len() != 5 + 16 + 32 + 64 {
        return Err(Error::Message("invalid sync hello".to_string()));
    }
    let peer_pq = &hello[..5] == b"PQSYN";
    if &hello[..5] != b"SYNC1" && !peer_pq {
        return Err(Error::Message("unsupported sync preamble".to_string()));
    }
    if pq && !peer_pq {
        return Err(Error::Message(
            "PQNoise listener rejected non-PQ SYNC1 downgrade".to_string(),
        ));
    }
    let mut nonce_check = [0u8; 16];
    nonce_check.copy_from_slice(&hello[5..21]);
    let mut author_pk = [0u8; 32];
    author_pk.copy_from_slice(&hello[21..53]);
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&hello[53..117]);
    verify_sync_hello(&author_pk, &signature, namespace, &nonce_check)?;
    let pq_material = if pq && peer_pq {
        #[cfg(feature = "advanced")]
        {
            let kem = pqnoise::PqKeypair::generate()?;
            let mut x_sk = [0u8; 32];
            rng::fill(&mut x_sk)?;
            let x_pk =
                x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(x_sk)).to_bytes();
            let mut offer = Vec::with_capacity(32 + kem.ek_bytes.len());
            offer.extend_from_slice(&x_pk);
            offer.extend_from_slice(&kem.ek_bytes);
            write_raw(&mut stream, &offer).await?;
            let first = read_pq_first(&mut stream).await?;
            let keys = pqnoise::responder_handshake(&mut stream, &first, &x_sk, &kem.seed).await?;
            x_sk.zeroize();
            Some(PqSessionMaterial {
                send: keys.send,
                recv: keys.recv,
                transcript: keys.transcript,
            })
        }
        #[cfg(not(feature = "advanced"))]
        {
            return Err(Error::Message(
                "PqRequiredButUnavailable: PQNoise sync requires the `advanced` feature"
                    .to_string(),
            ));
        }
    } else if peer_pq && !pq {
        return Err(Error::Message(
            "peer requested PQNoise but listener is suite 1".to_string(),
        ));
    } else {
        None
    };
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&hello[5..21]);
    let mut session = derive_session(&key, &nonce, false, pq_material);
    run_server(store, namespace, &mut stream, &mut session).await
}

#[cfg(feature = "advanced")]
async fn read_pq_first(stream: &mut TcpStream) -> Result<Vec<u8>> {
    timeout(SYNC_READ_TIMEOUT, async {
        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await?;
        let len = u16::from_be_bytes(len_buf) as usize;
        if len == 0 || len > 65535 {
            return Err(Error::Message("invalid pqnoise frame".to_string()));
        }
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf).await?;
        Ok(buf)
    })
    .await
    .map_err(|_| Error::Message("sync read timed out".to_string()))?
}

async fn run_client(
    store: &mut MemoryStore,
    namespace: &str,
    stream: &mut TcpStream,
    session: &mut Session,
) -> Result<SyncReport> {
    let local = inventory(store, namespace)?;
    let hello = SyncMsg {
        op: "hello".to_string(),
        namespace: namespace.to_string(),
        epoch: current_epoch(EPOCH_SECS),
        heads: dag_heads(&local),
        inventory: local.clone(),
        want: Vec::new(),
        nodes: Vec::new(),
    };
    write_msg(stream, session, &hello).await?;
    let remote = read_msg(stream, session).await?;
    if !epoch_accepted(EPOCH_SECS, remote.epoch, now_unix()) {
        return Err(Error::Message("sync epoch rejected".to_string()));
    }
    let missing_remote = missing_nodes(&remote.inventory, &local);
    if !missing_remote.is_empty() {
        let nodes = load_nodes(store, &missing_remote)?;
        write_msg(
            stream,
            session,
            &SyncMsg {
                op: "nodes".to_string(),
                namespace: namespace.to_string(),
                epoch: current_epoch(EPOCH_SECS),
                heads: Vec::new(),
                inventory: Vec::new(),
                want: Vec::new(),
                nodes,
            },
        )
        .await?;
    }
    let missing_local = missing_nodes(&local, &remote.inventory);
    let want: Vec<String> = missing_local.iter().map(|n| n.dag_hash.clone()).collect();
    write_msg(
        stream,
        session,
        &SyncMsg {
            op: "want".to_string(),
            namespace: namespace.to_string(),
            epoch: current_epoch(EPOCH_SECS),
            heads: Vec::new(),
            inventory: Vec::new(),
            want: want.clone(),
            nodes: Vec::new(),
        },
    )
    .await?;
    let mut pulled = 0usize;
    if !want.is_empty() {
        let incoming = read_msg(stream, session).await?;
        pulled = apply_nodes(store, namespace, &incoming.nodes)?;
    }
    let ack = read_msg(stream, session).await?;
    let after = inventory(store, namespace)?;
    Ok(SyncReport {
        namespace: namespace.to_string(),
        pulled,
        pushed: missing_remote.len(),
        local_head: namespace_head(&after),
        remote_head: if ack.heads.is_empty() {
            namespace_head(&remote.inventory)
        } else {
            ack.heads[0].clone()
        },
        lag: missing_nodes(&after, &remote.inventory).len(),
    })
}

async fn run_server(
    store: Arc<Mutex<MemoryStore>>,
    namespace: &str,
    stream: &mut TcpStream,
    session: &mut Session,
) -> Result<()> {
    let hello = read_msg(stream, session).await?;
    if hello.namespace != namespace {
        return Err(Error::Message("sync namespace mismatch".to_string()));
    }
    if !epoch_accepted(EPOCH_SECS, hello.epoch, now_unix()) {
        return Err(Error::Message("sync epoch rejected".to_string()));
    }
    let local = {
        let store = store.lock().await;
        inventory(&store, namespace)?
    };
    write_msg(
        stream,
        session,
        &SyncMsg {
            op: "inventory".to_string(),
            namespace: namespace.to_string(),
            epoch: current_epoch(EPOCH_SECS),
            heads: dag_heads(&local),
            inventory: local.clone(),
            want: Vec::new(),
            nodes: Vec::new(),
        },
    )
    .await?;
    let incoming_from_client = missing_nodes(&local, &hello.inventory);
    if !incoming_from_client.is_empty() {
        let incoming = read_msg(stream, session).await?;
        let mut store = store.lock().await;
        apply_nodes(&mut store, namespace, &incoming.nodes)?;
    }
    let want = read_msg(stream, session).await?;
    let (nodes, after) = {
        let store = store.lock().await;
        let local = inventory(&store, namespace)?;
        let nodes = if !want.want.is_empty() {
            let wanted: Vec<DagMeta> = local
                .iter()
                .filter(|node| want.want.iter().any(|hash| hash == &node.dag_hash))
                .cloned()
                .collect();
            load_nodes(&store, &wanted)?
        } else {
            Vec::new()
        };
        (nodes, inventory(&store, namespace)?)
    };
    if !want.want.is_empty() {
        write_msg(
            stream,
            session,
            &SyncMsg {
                op: "nodes".to_string(),
                namespace: namespace.to_string(),
                epoch: current_epoch(EPOCH_SECS),
                heads: Vec::new(),
                inventory: Vec::new(),
                want: Vec::new(),
                nodes,
            },
        )
        .await?;
    }
    write_msg(
        stream,
        session,
        &SyncMsg {
            op: "ack".to_string(),
            namespace: namespace.to_string(),
            epoch: current_epoch(EPOCH_SECS),
            heads: vec![namespace_head(&after)],
            inventory: Vec::new(),
            want: Vec::new(),
            nodes: Vec::new(),
        },
    )
    .await?;
    Ok(())
}

fn load_nodes(store: &MemoryStore, metas: &[DagMeta]) -> Result<Vec<SyncNode>> {
    let mut nodes = Vec::new();
    for meta in metas {
        let markdown = store.note_markdown(&meta.id)?;
        nodes.push(SyncNode {
            meta: meta.clone(),
            markdown,
        });
    }
    topo_nodes(nodes)
}

fn apply_nodes(store: &mut MemoryStore, namespace: &str, nodes: &[SyncNode]) -> Result<usize> {
    apply_synced_nodes(
        store,
        namespace,
        &nodes
            .iter()
            .map(|node| (node.meta.clone(), node.markdown.clone()))
            .collect::<Vec<_>>(),
    )
}

pub fn apply_synced_nodes(
    store: &mut MemoryStore,
    namespace: &str,
    nodes: &[(DagMeta, String)],
) -> Result<usize> {
    let packed: Vec<SyncNode> = nodes
        .iter()
        .map(|(meta, markdown)| SyncNode {
            meta: meta.clone(),
            markdown: markdown.clone(),
        })
        .collect();
    detect_cycles(&packed)?;
    let ordered = topo_nodes(packed)?;
    let mut known: HashSet<String> = HashSet::new();
    for note in store.indexed_notes()? {
        if note.namespace != namespace {
            continue;
        }
        if let Some(dag) = note.dag_hash {
            known.insert(dag);
        }
        known.insert(note.hash);
    }
    let mut applied = 0usize;
    for node in ordered {
        if node.meta.dag_hash.is_empty() {
            return Err(Error::Message(
                "synced node is missing dag_hash".to_string(),
            ));
        }
        for parent in &node.meta.parent_hashes {
            if parent.is_empty() {
                continue;
            }
            if !known.contains(parent) {
                return Err(Error::Message(format!(
                    "synced node is missing parent {parent}"
                )));
            }
        }
        store.apply_synced_markdown_checked(
            namespace,
            Path::new(&node.meta.path),
            &node.markdown,
            Some(&node.meta.dag_hash),
        )?;
        known.insert(node.meta.dag_hash.clone());
        if let Ok(parsed) = crate::vault::Note::parse(&node.markdown) {
            if let Some(hash) = parsed.get_str("hash") {
                known.insert(hash);
            }
        }
        applied += 1;
    }
    Ok(applied)
}

fn detect_cycles(nodes: &[SyncNode]) -> Result<()> {
    let mut graph: HashMap<&str, Vec<&str>> = HashMap::new();
    for node in nodes {
        graph.insert(
            node.meta.dag_hash.as_str(),
            node.meta.parent_hashes.iter().map(String::as_str).collect(),
        );
    }
    let mut visiting = HashSet::new();
    let mut visited = HashSet::new();
    for hash in graph.keys().copied() {
        if dfs_cycle(hash, &graph, &mut visiting, &mut visited) {
            return Err(Error::Message("synced DAG contains a cycle".to_string()));
        }
    }
    Ok(())
}

fn dfs_cycle<'a>(
    hash: &'a str,
    graph: &HashMap<&'a str, Vec<&'a str>>,
    visiting: &mut HashSet<&'a str>,
    visited: &mut HashSet<&'a str>,
) -> bool {
    if visited.contains(hash) {
        return false;
    }
    if !visiting.insert(hash) {
        return true;
    }
    if let Some(parents) = graph.get(hash) {
        for parent in parents {
            if graph.contains_key(parent) && dfs_cycle(parent, graph, visiting, visited) {
                return true;
            }
        }
    }
    visiting.remove(hash);
    visited.insert(hash);
    false
}

fn topo_nodes(nodes: Vec<SyncNode>) -> Result<Vec<SyncNode>> {
    let mut by_hash: HashMap<String, SyncNode> = HashMap::new();
    for node in nodes {
        by_hash.insert(node.meta.dag_hash.clone(), node);
    }
    let mut remaining: HashSet<String> = by_hash.keys().cloned().collect();
    let mut ordered = Vec::new();
    while !remaining.is_empty() {
        let ready: Vec<String> = remaining
            .iter()
            .filter(|hash| {
                by_hash[*hash]
                    .meta
                    .parent_hashes
                    .iter()
                    .all(|parent| !remaining.contains(parent))
            })
            .cloned()
            .collect();
        if ready.is_empty() {
            return Err(Error::Message("synced DAG contains a cycle".to_string()));
        }
        for hash in ready {
            remaining.remove(&hash);
            if let Some(node) = by_hash.remove(&hash) {
                ordered.push(node);
            }
        }
    }
    Ok(ordered)
}

fn derive_session(
    ns_key: &[u8; 32],
    nonce: &[u8; 16],
    initiator: bool,
    pq: Option<PqSessionMaterial>,
) -> Session {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SYNC_DST);
    hasher.update(ns_key);
    hasher.update(nonce);
    let version = if let Some(material) = pq {
        // Mix directional PQ keys in a party-independent order so both peers
        // derive the same sync session: initiator-send || responder-send.
        if initiator {
            hasher.update(&material.send);
            hasher.update(&material.recv);
        } else {
            hasher.update(&material.recv);
            hasher.update(&material.send);
        }
        hasher.update(&material.transcript);
        SYNC_VERSION_PQ
    } else {
        SYNC_VERSION_CLASSICAL
    };
    let mut okm = [0u8; 64];
    hasher.finalize_xof().fill(&mut okm);
    let mut k1 = [0u8; 32];
    let mut k2 = [0u8; 32];
    k1.copy_from_slice(&okm[..32]);
    k2.copy_from_slice(&okm[32..]);
    okm.zeroize();
    if initiator {
        Session {
            send: k1,
            recv: k2,
            send_seq: FrameSeq::new(0, version),
            recv_seq: FrameSeq::new(1, version),
        }
    } else {
        Session {
            send: k2,
            recv: k1,
            send_seq: FrameSeq::new(1, version),
            recv_seq: FrameSeq::new(0, version),
        }
    }
}

async fn write_msg(stream: &mut TcpStream, session: &mut Session, msg: &SyncMsg) -> Result<()> {
    let mut payload = Vec::new();
    ciborium::into_writer(msg, &mut payload)
        .map_err(|err| Error::Message(format!("cbor encode: {err}")))?;
    let sealed = seal_frame(&session.send, &payload, &mut session.send_seq)?;
    write_raw(stream, &sealed).await
}

async fn read_msg(stream: &mut TcpStream, session: &mut Session) -> Result<SyncMsg> {
    let sealed = read_raw(stream).await?;
    let payload = open_frame(&session.recv, &sealed, &mut session.recv_seq)?;
    ciborium::from_reader(payload.as_slice())
        .map_err(|err| Error::Message(format!("cbor decode: {err}")))
}

fn nonce_from_seq(seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&seq.to_be_bytes());
    nonce
}

fn frame_aad(seq: u64, direction: u8, version: u8) -> [u8; 10] {
    let mut aad = [0u8; 10];
    aad[..8].copy_from_slice(&seq.to_be_bytes());
    aad[8] = direction;
    aad[9] = version;
    aad
}

pub(crate) fn seal_frame(key: &[u8; 32], plaintext: &[u8], seq: &mut FrameSeq) -> Result<Vec<u8>> {
    let nonce_bytes = nonce_from_seq(seq.seq);
    let aad = frame_aad(seq.seq, seq.direction, seq.version);
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| Error::Message("invalid aead key".to_string()))?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Message("sync encrypt failed".to_string()))?;
    let mut out = Vec::with_capacity(8 + ciphertext.len());
    out.extend_from_slice(&seq.seq.to_be_bytes());
    out.extend_from_slice(&ciphertext);
    seq.seq = seq.seq.saturating_add(1);
    Ok(out)
}

pub(crate) fn open_frame(key: &[u8; 32], envelope: &[u8], seq: &mut FrameSeq) -> Result<Vec<u8>> {
    if envelope.len() < 8 + 16 {
        return Err(Error::Message("invalid sync envelope".to_string()));
    }
    let mut seq_bytes = [0u8; 8];
    seq_bytes.copy_from_slice(&envelope[..8]);
    let frame_seq = u64::from_be_bytes(seq_bytes);
    if frame_seq != seq.seq {
        return Err(Error::Message(
            "sync frame seq mismatch (replay, reorder, or drop)".to_string(),
        ));
    }
    let nonce_bytes = nonce_from_seq(frame_seq);
    let aad = frame_aad(frame_seq, seq.direction, seq.version);
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| Error::Message("invalid aead key".to_string()))?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &envelope[8..],
                aad: &aad,
            },
        )
        .map_err(|_| Error::Message("sync decrypt failed".to_string()))?;
    seq.seq = seq.seq.saturating_add(1);
    Ok(plaintext)
}

async fn write_raw(stream: &mut TcpStream, payload: &[u8]) -> Result<()> {
    timeout(SYNC_READ_TIMEOUT, async {
        stream
            .write_all(&(payload.len() as u32).to_be_bytes())
            .await?;
        stream.write_all(payload).await?;
        stream.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| Error::Message("sync write timed out".to_string()))?
    .map_err(|err| Error::Message(err.to_string()))?;
    Ok(())
}

async fn read_raw(stream: &mut TcpStream) -> Result<Vec<u8>> {
    timeout(SYNC_READ_TIMEOUT, async {
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > MAX_SYNC_FRAME {
            return Err(Error::Message("invalid sync frame".to_string()));
        }
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf).await?;
        Ok(buf)
    })
    .await
    .map_err(|_| Error::Message("sync read timed out".to_string()))?
}

pub fn ciphertext_hides_plaintext(frame: &[u8], needle: &str) -> bool {
    !frame
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(feature = "advanced"))]
    use crate::store::StoreConfig;

    #[test]
    fn missing_nodes_are_hash_deltas_only() {
        let local = vec![DagMeta {
            id: "a".into(),
            dag_hash: "blake3:aa".into(),
            parent_hashes: vec![],
            path: "notes/a.md".into(),
        }];
        let remote = vec![
            local[0].clone(),
            DagMeta {
                id: "b".into(),
                dag_hash: "blake3:bb".into(),
                parent_hashes: vec!["blake3:aa".into()],
                path: "notes/b.md".into(),
            },
        ];
        let missing = missing_nodes(&local, &remote);
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].id, "b");
        assert_eq!(dag_heads(&remote), vec!["blake3:bb".to_string()]);
    }

    #[test]
    fn session_keys_mix_pq_handshake_material() {
        let ns_key = [7u8; 32];
        let nonce = [9u8; 16];
        let classical = derive_session(&ns_key, &nonce, true, None);
        let mut pq_send = [1u8; 32];
        let pq_recv = [2u8; 32];
        let transcript = [3u8; 32];
        let mixed = derive_session(
            &ns_key,
            &nonce,
            true,
            Some(PqSessionMaterial {
                send: pq_send,
                recv: pq_recv,
                transcript,
            }),
        );
        assert_ne!(classical.send, mixed.send);
        assert_ne!(classical.recv, mixed.recv);
        pq_send[0] ^= 0xff;
        let mixed_other = derive_session(
            &ns_key,
            &nonce,
            true,
            Some(PqSessionMaterial {
                send: pq_send,
                recv: pq_recv,
                transcript,
            }),
        );
        assert_ne!(mixed.send, mixed_other.send);
        let responder = derive_session(
            &ns_key,
            &nonce,
            false,
            Some(PqSessionMaterial {
                send: pq_recv,
                recv: [1u8; 32],
                transcript,
            }),
        );
        let initiator = derive_session(
            &ns_key,
            &nonce,
            true,
            Some(PqSessionMaterial {
                send: [1u8; 32],
                recv: pq_recv,
                transcript,
            }),
        );
        assert_eq!(initiator.send, responder.recv);
        assert_eq!(initiator.recv, responder.send);
        let _ = pq_recv;
    }

    #[test]
    fn aead_frames_reject_replay_reorder_and_drop() {
        let key = [4u8; 32];
        let mut sender = FrameSeq::new(0, 2);
        let mut receiver = FrameSeq::new(0, 2);
        let first = seal_frame(&key, b"one", &mut sender).unwrap();
        let second = seal_frame(&key, b"two", &mut sender).unwrap();
        assert_eq!(open_frame(&key, &first, &mut receiver).unwrap(), b"one");
        let replay = open_frame(&key, &first, &mut receiver).unwrap_err();
        assert!(
            replay.to_string().to_lowercase().contains("seq")
                || replay.to_string().to_lowercase().contains("decrypt")
                || replay.to_string().to_lowercase().contains("replay")
        );

        let mut receiver = FrameSeq::new(0, 2);
        let reorder = open_frame(&key, &second, &mut receiver).unwrap_err();
        assert!(
            reorder.to_string().to_lowercase().contains("seq")
                || reorder.to_string().to_lowercase().contains("decrypt")
                || reorder.to_string().to_lowercase().contains("reorder")
        );

        let mut sender = FrameSeq::new(0, 2);
        let mut receiver = FrameSeq::new(0, 2);
        let _dropped = seal_frame(&key, b"drop-me", &mut sender).unwrap();
        let after_drop = seal_frame(&key, b"after-drop", &mut sender).unwrap();
        let dropped = open_frame(&key, &after_drop, &mut receiver).unwrap_err();
        assert!(
            dropped.to_string().to_lowercase().contains("seq")
                || dropped.to_string().to_lowercase().contains("decrypt")
                || dropped.to_string().to_lowercase().contains("drop")
        );
    }

    #[cfg(not(feature = "advanced"))]
    #[tokio::test]
    async fn server_without_advanced_rejects_hybrid_session_request() {
        let tmp = tempfile::TempDir::new().unwrap();
        let vault = tmp.path().join("vault");
        let data = tmp.path().join("data");
        let store = MemoryStore::open(StoreConfig {
            vault_root: vault,
            data_dir: data.clone(),
        })
        .unwrap();
        let key = load_or_create_key(&data, "notes").unwrap();
        let author = load_or_create_author(&data, "notes").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            serve_peer(
                Arc::new(Mutex::new(store)),
                "notes",
                key,
                author,
                stream,
                true,
            )
            .await
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let nonce = [3u8; 16];
        let (author_pk, signature) = sign_sync_hello(&author, "notes", &nonce).unwrap();
        let mut hello = Vec::from(b"PQSYN" as &[u8]);
        hello.extend_from_slice(&nonce);
        hello.extend_from_slice(&author_pk);
        hello.extend_from_slice(&signature);
        write_raw(&mut client, &hello).await.unwrap();

        let server_err = server.await.unwrap().unwrap_err();
        assert!(
            server_err.to_string().contains("PqRequiredButUnavailable"),
            "hybrid request must be rejected, got {server_err}"
        );
        let mut buf = [0u8; 8];
        let read = timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("server should close instead of offering a classic session");
        assert!(
            matches!(read, Ok(0) | Err(_)),
            "server must not continue a classic session after a PQSYN hello"
        );
    }
}
