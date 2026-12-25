use zeroize::Zeroize;

use crate::error::{Error, Result};

pub fn fill(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|err| Error::Message(err.to_string()))
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    fill(&mut out)?;
    Ok(out)
}

pub fn random_u64() -> Result<u64> {
    Ok(u64::from_le_bytes(random_bytes()?))
}

/// Uniform integer in `0..=max` using rejection sampling.
pub fn random_inclusive(max: usize) -> Result<usize> {
    if max == 0 {
        return Ok(0);
    }
    let span = max as u64 + 1;
    loop {
        let value = random_u64()?;
        let zone = u64::MAX - (u64::MAX % span);
        if value < zone {
            return Ok((value % span) as usize);
        }
    }
}

pub fn shuffle<T>(items: &mut [T]) -> Result<()> {
    for i in (1..items.len()).rev() {
        let j = random_inclusive(i)?;
        items.swap(i, j);
    }
    Ok(())
}

pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hex_decode(value: &str) -> Result<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        return Err(Error::Message("invalid hex".to_string()));
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    let bytes = value.as_bytes();
    for chunk in bytes.chunks(2) {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

pub fn hex_decode_32(value: &str) -> Result<[u8; 32]> {
    let bytes = hex_decode(value)?;
    bytes
        .try_into()
        .map_err(|_| Error::Message("expected 32-byte hex".to_string()))
}

fn hex_nibble(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(Error::Message("invalid hex".to_string())),
    }
}

pub fn wipe(buf: &mut [u8]) {
    buf.zeroize();
}
