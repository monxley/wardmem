//! Tor `.onion` v3 hostname checks and SOCKS5 client dialing.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::{Error, Result};

pub fn is_onion_v3(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let Some(name) = host.strip_suffix(".onion") else {
        return false;
    };
    name.len() == 56 && name.chars().all(|c| matches!(c, 'a'..='z' | '2'..='7'))
}

pub fn parse_socks5(addr: &str) -> Result<(String, u16)> {
    let (host, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| Error::Message("SOCKS5 address must be host:port".to_string()))?;
    let port: u16 = port
        .parse()
        .map_err(|_| Error::Message("invalid SOCKS5 port".to_string()))?;
    if host.is_empty() {
        return Err(Error::Message("invalid SOCKS5 host".to_string()));
    }
    Ok((host.to_string(), port))
}

pub async fn socks5_connect(socks: &str, dest_host: &str, dest_port: u16) -> Result<TcpStream> {
    if dest_host.ends_with(".onion") && !is_onion_v3(dest_host) {
        return Err(Error::Message("invalid Tor onion v3 hostname".to_string()));
    }
    let (socks_host, socks_port) = parse_socks5(socks)?;
    let mut stream = TcpStream::connect((socks_host.as_str(), socks_port))
        .await
        .map_err(|err| Error::Message(err.to_string()))?;
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greet = [0u8; 2];
    stream.read_exact(&mut greet).await?;
    if greet != [0x05, 0x00] {
        return Err(Error::Message("SOCKS5 authentication rejected".to_string()));
    }
    let host_bytes = dest_host.as_bytes();
    if host_bytes.len() > 255 {
        return Err(Error::Message("SOCKS5 hostname too long".to_string()));
    }
    let mut req = Vec::with_capacity(7 + host_bytes.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&dest_port.to_be_bytes());
    stream.write_all(&req).await?;
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(Error::Message("SOCKS5 connect failed".to_string()));
    }
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        _ => return Err(Error::Message("SOCKS5 reply address type".to_string())),
    }
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn onion_v3_accepts_56_char_base32() {
        let host = format!("{}.onion", "a".repeat(56));
        assert!(is_onion_v3(&host));
        assert!(!is_onion_v3("example.onion"));
        assert!(!is_onion_v3("abc.onion"));
        assert!(!is_onion_v3(&format!("{}.onion", "1".repeat(56))));
    }
}
