//! E2EE namespace delta-sync over the bi-temporal BLAKE3 Merkle-DAG.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroize;

use crate::amcp::pqnoise;
use crate::amcp::rng;
use crate::amcp::state::{current_epoch, epoch_accepted};
use crate::engine::temporal::merkle_root;
use crate::error::{Error, Result};
use crate::metrics;
use crate::path::validate_namespace;
use crate::store::MemoryStore;

const SYNC_DST: &[u8] = b"wardmem-sync-e2ee-v4";
const EPOCH_SECS: u64 = 600;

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
    if !bind.ip().is_loopback() {
        return Err(Error::Message(
            "refusing non-loopback sync bind address".to_string(),
        ));
    }
    let key = load_or_create_key(&data_dir, &namespace)?;
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|err| Error::Message(err.to_string()))?;
    let store = std::sync::Arc::new(tokio::sync::Mutex::new(store));
    loop {
        let (stream, _) = listener
            .accept()
            .await
            .map_err(|err| Error::Message(err.to_string()))?;
        let store = store.clone();
        let namespace = namespace.clone();
        tokio::spawn(async move {
            let mut store = store.lock().await;
            let _ = serve_peer(&mut store, &namespace, key, stream, pq).await;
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
    let key = load_or_create_key(data_dir, namespace)?;
    let mut stream = TcpStream::connect(peer)
        .await
        .map_err(|err| Error::Message(err.to_string()))?;
    let session = client_handshake(&mut stream, &key, pq).await?;
    let result = run_client(store, namespace, &mut stream, &session).await;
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
}

impl Drop for Session {
    fn drop(&mut self) {
        self.send.zeroize();
        self.recv.zeroize();
    }
}

fn session_zeroize(session: Session) {
    drop(session);
}

async fn client_handshake(stream: &mut TcpStream, ns_key: &[u8; 32], pq: bool) -> Result<Session> {
    let nonce = rng::random_bytes::<16>()?;
    let mut hello = Vec::from(if pq {
        b"PQSYN" as &[u8]
    } else {
        b"SYNC1" as &[u8]
    });
    hello.extend_from_slice(&nonce);
    write_raw(stream, &hello).await?;
    if pq {
        let offer = read_raw(stream).await?;
        if offer.len() != 32 + crate::amcp::constants::MLKEM768_EK_LEN {
            return Err(Error::Message("invalid PQNoise sync offer".to_string()));
        }
        let mut server_pk = [0u8; 32];
        server_pk.copy_from_slice(&offer[..32]);
        let _keys = pqnoise::initiator_handshake(stream, &server_pk, &offer[32..]).await?;
    }
    Ok(derive_session(ns_key, &nonce, true))
}

async fn serve_peer(
    store: &mut MemoryStore,
    namespace: &str,
    key: [u8; 32],
    mut stream: TcpStream,
    pq: bool,
) -> Result<()> {
    let hello = read_raw(&mut stream).await?;
    if hello.len() != 5 + 16 {
        return Err(Error::Message("invalid sync hello".to_string()));
    }
    let peer_pq = &hello[..5] == b"PQSYN";
    if &hello[..5] != b"SYNC1" && !peer_pq {
        return Err(Error::Message("unsupported sync preamble".to_string()));
    }
    if pq && peer_pq {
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
        let _keys = pqnoise::responder_handshake(&mut stream, &first, &x_sk, &kem.seed).await?;
        x_sk.zeroize();
    } else if peer_pq && !pq {
        return Err(Error::Message(
            "peer requested PQNoise but listener is suite 1".to_string(),
        ));
    }
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&hello[5..]);
    let session = derive_session(&key, &nonce, false);
    run_server(store, namespace, &mut stream, &session).await
}

async fn read_pq_first(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len == 0 || len > 65535 {
        return Err(Error::Message("invalid pqnoise frame".to_string()));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn run_client(
    store: &mut MemoryStore,
    namespace: &str,
    stream: &mut TcpStream,
    session: &Session,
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
    write_msg(stream, &session.send, &hello).await?;
    let remote = read_msg(stream, &session.recv).await?;
    if !epoch_accepted(EPOCH_SECS, remote.epoch, crate::amcp::state::now_unix()) {
        return Err(Error::Message("sync epoch rejected".to_string()));
    }
    let missing_remote = missing_nodes(&remote.inventory, &local);
    if !missing_remote.is_empty() {
        let nodes = load_nodes(store, &missing_remote)?;
        write_msg(
            stream,
            &session.send,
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
        &session.send,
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
        let incoming = read_msg(stream, &session.recv).await?;
        pulled = apply_nodes(store, namespace, &incoming.nodes)?;
    }
    let ack = read_msg(stream, &session.recv).await?;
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
    store: &mut MemoryStore,
    namespace: &str,
    stream: &mut TcpStream,
    session: &Session,
) -> Result<()> {
    let hello = read_msg(stream, &session.recv).await?;
    if hello.namespace != namespace {
        return Err(Error::Message("sync namespace mismatch".to_string()));
    }
    if !epoch_accepted(EPOCH_SECS, hello.epoch, crate::amcp::state::now_unix()) {
        return Err(Error::Message("sync epoch rejected".to_string()));
    }
    let local = inventory(store, namespace)?;
    write_msg(
        stream,
        &session.send,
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
        let incoming = read_msg(stream, &session.recv).await?;
        apply_nodes(store, namespace, &incoming.nodes)?;
    }
    let want = read_msg(stream, &session.recv).await?;
    let local = inventory(store, namespace)?;
    if !want.want.is_empty() {
        let wanted: Vec<DagMeta> = local
            .iter()
            .filter(|node| want.want.iter().any(|hash| hash == &node.dag_hash))
            .cloned()
            .collect();
        let nodes = load_nodes(store, &wanted)?;
        write_msg(
            stream,
            &session.send,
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
    let after = inventory(store, namespace)?;
    write_msg(
        stream,
        &session.send,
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
    Ok(topo_nodes(nodes))
}

fn apply_nodes(store: &mut MemoryStore, namespace: &str, nodes: &[SyncNode]) -> Result<usize> {
    let ordered = topo_nodes(nodes.to_vec());
    let mut applied = 0usize;
    for node in ordered {
        if node.meta.dag_hash.is_empty() {
            continue;
        }
        store.apply_synced_markdown(namespace, Path::new(&node.meta.path), &node.markdown)?;
        applied += 1;
    }
    Ok(applied)
}

fn topo_nodes(mut nodes: Vec<SyncNode>) -> Vec<SyncNode> {
    let mut by_hash: HashMap<String, SyncNode> = HashMap::new();
    for node in nodes.drain(..) {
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
            for hash in remaining.drain() {
                if let Some(node) = by_hash.remove(&hash) {
                    ordered.push(node);
                }
            }
            break;
        }
        for hash in ready {
            remaining.remove(&hash);
            if let Some(node) = by_hash.remove(&hash) {
                ordered.push(node);
            }
        }
    }
    ordered
}

fn derive_session(ns_key: &[u8; 32], nonce: &[u8; 16], initiator: bool) -> Session {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SYNC_DST);
    hasher.update(ns_key);
    hasher.update(nonce);
    let mut okm = [0u8; 64];
    hasher.finalize_xof().fill(&mut okm);
    let mut k1 = [0u8; 32];
    let mut k2 = [0u8; 32];
    k1.copy_from_slice(&okm[..32]);
    k2.copy_from_slice(&okm[32..]);
    okm.zeroize();
    if initiator {
        Session { send: k1, recv: k2 }
    } else {
        Session { send: k2, recv: k1 }
    }
}

async fn write_msg(stream: &mut TcpStream, key: &[u8; 32], msg: &SyncMsg) -> Result<()> {
    let mut payload = Vec::new();
    ciborium::into_writer(msg, &mut payload)
        .map_err(|err| Error::Message(format!("cbor encode: {err}")))?;
    let sealed = seal(key, &payload)?;
    write_raw(stream, &sealed).await
}

async fn read_msg(stream: &mut TcpStream, key: &[u8; 32]) -> Result<SyncMsg> {
    let sealed = read_raw(stream).await?;
    let payload = open(key, &sealed)?;
    ciborium::from_reader(payload.as_slice())
        .map_err(|err| Error::Message(format!("cbor decode: {err}")))
}

fn seal(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    let nonce_bytes = rng::random_bytes::<12>()?;
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| Error::Message("invalid aead key".to_string()))?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
        .map_err(|_| Error::Message("sync encrypt failed".to_string()))?;
    let mut out = Vec::with_capacity(12 + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn open(key: &[u8; 32], envelope: &[u8]) -> Result<Vec<u8>> {
    if envelope.len() < 12 + 16 {
        return Err(Error::Message("invalid sync envelope".to_string()));
    }
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| Error::Message("invalid aead key".to_string()))?;
    cipher
        .decrypt(Nonce::from_slice(&envelope[..12]), &envelope[12..])
        .map_err(|_| Error::Message("sync decrypt failed".to_string()))
}

async fn write_raw(stream: &mut TcpStream, payload: &[u8]) -> Result<()> {
    stream
        .write_all(&(payload.len() as u32).to_be_bytes())
        .await?;
    stream.write_all(payload).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_raw(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > 16 * 1024 * 1024 {
        return Err(Error::Message("invalid sync frame".to_string()));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

pub fn ciphertext_hides_plaintext(frame: &[u8], needle: &str) -> bool {
    !frame
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
