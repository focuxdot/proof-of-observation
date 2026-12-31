// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Frames between the enclave and its parent: one type byte, a big-endian length, the payload.

use std::io::{ErrorKind, Read, Write};

pub const REQ_HEAD: u8 = 0x01;
pub const REQ_BODY: u8 = 0x02;
/// On a WebSocket connection: plaintext for the upstream, and `{nonce}` before each turn.
pub const WS_OUT: u8 = 0x03;
pub const WS_TURN: u8 = 0x04;
pub const RESP_HEAD: u8 = 0x10;
pub const RESP_CHUNK: u8 = 0x11;
pub const RESP_TRAILER: u8 = 0x12;
/// Plaintext from the upstream, and `{reason}` once nothing more on the connection is signed.
pub const WS_IN: u8 = 0x13;
pub const WS_UNSIGNED: u8 = 0x14;
pub const ERR: u8 = 0x1f;
pub const STATS: u8 = 0x20;

pub fn read_frame<R: Read>(r: &mut R, max: usize) -> std::io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr)?;
    let t = hdr[0];
    let n = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if n > max {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "请求帧超过上限",
        ));
    }
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf)?;
    Ok((t, buf))
}

pub fn write_frame<W: Write>(w: &mut W, t: u8, data: &[u8]) -> std::io::Result<()> {
    let mut hdr = [0u8; 5];
    hdr[0] = t;
    hdr[1..].copy_from_slice(&(data.len() as u32).to_be_bytes());
    w.write_all(&hdr)?;
    w.write_all(data)?;
    Ok(())
}
