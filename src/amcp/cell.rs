use serde::{de::DeserializeOwned, Serialize};

use super::constants::{AMCP_VER, CELL_SIZE, HEADER_LEN, SUITE_ID};
use super::rng;
use crate::error::{Error, Result};

/// Encode a CBOR payload into a fixed-size cell with CSPRNG padding.
pub fn seal_cell<T: Serialize>(value: &T, cell_size: usize) -> Result<Vec<u8>> {
    if cell_size < HEADER_LEN + 16 {
        return Err(Error::Message("cell size too small".to_string()));
    }
    let mut payload = Vec::new();
    ciborium::into_writer(value, &mut payload)
        .map_err(|err| Error::Message(format!("cbor encode: {err}")))?;
    if payload.len() > cell_size - HEADER_LEN {
        return Err(Error::Message("payload exceeds cell size".to_string()));
    }
    let mut cell = vec![0u8; cell_size];
    cell[0] = AMCP_VER;
    cell[1..3].copy_from_slice(&SUITE_ID.to_be_bytes());
    let len = payload.len() as u16;
    cell[3..5].copy_from_slice(&len.to_be_bytes());
    cell[HEADER_LEN..HEADER_LEN + payload.len()].copy_from_slice(&payload);
    rng::fill(&mut cell[HEADER_LEN + payload.len()..])?;
    Ok(cell)
}

pub fn open_cell<T: DeserializeOwned>(cell: &[u8], cell_size: usize) -> Result<T> {
    if cell.len() != cell_size {
        return Err(Error::Message("cell length mismatch".to_string()));
    }
    if cell[0] != AMCP_VER {
        return Err(Error::Message("unsupported AMCP version".to_string()));
    }
    let suite = u16::from_be_bytes([cell[1], cell[2]]);
    if suite != SUITE_ID {
        return Err(Error::Message("unsupported AMCP suite".to_string()));
    }
    let payload_len = u16::from_be_bytes([cell[3], cell[4]]) as usize;
    if HEADER_LEN + payload_len > cell_size {
        return Err(Error::Message("invalid cell payload length".to_string()));
    }
    ciborium::from_reader(&cell[HEADER_LEN..HEADER_LEN + payload_len])
        .map_err(|err| Error::Message(format!("cbor decode: {err}")))
}

pub fn default_seal<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    seal_cell(value, CELL_SIZE)
}

pub fn default_open<T: DeserializeOwned>(cell: &[u8]) -> Result<T> {
    open_cell(cell, CELL_SIZE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Serialize, Deserialize, PartialEq)]
    struct Sample {
        op: String,
        n: u8,
    }

    #[test]
    fn cells_are_exact_size_and_roundtrip() {
        let sample = Sample {
            op: "noop".to_string(),
            n: 7,
        };
        let a = default_seal(&sample).unwrap();
        let b = default_seal(&sample).unwrap();
        assert_eq!(a.len(), CELL_SIZE);
        assert_eq!(b.len(), CELL_SIZE);
        assert_ne!(a, b, "padding must be random");
        let opened: Sample = default_open(&a).unwrap();
        assert_eq!(opened, sample);
    }
}
