//! AMCP/1 protocol constants.

pub const AMCP_VER: u8 = 1;
/// Suite 1: Ristretto255 VOPRF (RFC 9497) + Noise_25519_ChaChaPoly + ChaCha20-Poly1305 cells.
pub const SUITE_ID: u16 = 1;
/// AMCP/2 protocol version used by PQNoise handshakes. AMCP/1 cells stay `ver = 1`.
pub const AMCP_VER_PQ: u8 = 2;
/// Suite 2: hybrid X25519 + ML-KEM-768 (`PQNoise`) with ChaCha20-Poly1305.
pub const SUITE_PQNOISE: u16 = 2;
/// Accept the current epoch and `EPOCH_LAG` previous epochs so in-flight envelopes survive rotation.
pub const EPOCH_LAG: u64 = 1;
pub const MLKEM768_EK_LEN: usize = 1184;
pub const MLKEM768_CT_LEN: usize = 1088;
pub const MLKEM768_DK_SEED_LEN: usize = 64;
pub const PQNOISE_MAGIC: &[u8; 4] = b"PQN2";

pub const CELL_SIZE: usize = 4096;
pub const BATCH_CELL_SIZE: usize = 16384;
pub const HEADER_LEN: usize = 1 + 2 + 2; // ver + suite_id + payload_len

pub const EPOCH_SECS: u64 = 600;
pub const EPOCH_GRACE_SECS: u64 = 15;
pub const READ_QUOTA_PER_EPOCH: usize = 30;
pub const RESPONSE_SLOT_MS: u64 = 50;
pub const SEARCH_DEADLINE_MS: u64 = 35;
pub const RESPONSE_JITTER_MS: u64 = 10;

pub const TOKEN_LEN: usize = 32;
pub const POINT_LEN: usize = 32;
pub const SCALAR_LEN: usize = 32;
pub const X25519_LEN: usize = 32;
pub const NULLIFIER_LEN: usize = 32;

pub const NOISE_IK: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
pub const NOISE_NK: &str = "Noise_NK_25519_ChaChaPoly_BLAKE2s";

pub const HASH_TO_GROUP_DST: &[u8] = b"amcp1-ristretto255-hash-to-group";
pub const DLEQ_DST: &[u8] = b"amcp1-batch-dleq";
pub const NULLIFIER_DST: &[u8] = b"amcp1-nullifier";
pub const VOPRF_SK_DST: &[u8] = b"amcp1-voprf-sk";
pub const HTTP_REQ_DST: &[u8] = b"amcp1-http-req";
pub const HTTP_RESP_DST: &[u8] = b"amcp1-http-resp";
pub const MINT_MAC_DST: &[u8] = b"amcp1-mint-mac";

pub const OP_NOOP: &str = "noop";
pub const OP_MINT: &str = "mint";
pub const OP_SPEND: &str = "spend";
pub const OP_PAIR: &str = "pair";
pub const OP_LIST_ALL: &str = "list_all";
pub const OP_SEARCH: &str = "search";
pub const OP_GET: &str = "get";
pub const OP_PROPOSE: &str = "propose_diode";

pub const STATUS_OK: &str = "ok";
pub const STATUS_OK_QUEUED: &str = "ok_queued";
pub const STATUS_ERROR: &str = "error";
pub const STATUS_NOOP: &str = "noop";
