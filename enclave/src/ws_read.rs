// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Reads the messages out of one direction of a WebSocket connection (RFC 6455, with the
// permessage-deflate extension of RFC 7692) from the bytes that pass by.
//
// The enclave is not an endpoint of the protocol: the parent's client frames, masks, compresses
// and answers pings. This only has to know what was said, so that it can be hashed and signed.
// Anything it does not understand is an error, after which nothing on the connection is signed.

use flate2::{Decompress, FlushDecompress, Status};

const BLOCK_BYTES: usize = 16 * 1024;

pub struct Reader {
    /// The client's direction; the server's is never masked.
    masked: bool,
    deflate: bool,
    /// Decoded bytes one message may have.
    limit: usize,
    head: Vec<u8>,
    frame: Option<Frame>,
    /// Whether the message being read is compressed.
    message: Option<bool>,
    text: Vec<u8>,
    /// Kept between messages: both sides may refer back to earlier ones.
    inflate: Option<Decompress>,
}

struct Frame {
    left: u64,
    mask: [u8; 4],
    at: usize,
    data: bool,
    fin: bool,
}

impl Reader {
    pub fn new(masked: bool, deflate: bool, limit: usize) -> Reader {
        Reader {
            masked,
            deflate,
            limit,
            head: Vec::new(),
            frame: None,
            message: None,
            text: Vec::new(),
            inflate: None,
        }
    }

    /// Hands every text message that is complete with these bytes to `each`.
    pub fn push(
        &mut self,
        mut bytes: &[u8],
        each: &mut dyn FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<(), String> {
        loop {
            let Some(mut frame) = self.frame.take() else {
                let missing = self.head_len() - self.head.len();
                if missing > 0 {
                    if bytes.is_empty() {
                        return Ok(());
                    }
                    let (taken, rest) = bytes.split_at(missing.min(bytes.len()));
                    self.head.extend_from_slice(taken);
                    bytes = rest;
                } else {
                    let head = std::mem::take(&mut self.head);
                    self.frame = Some(self.start_frame(&head)?);
                }
                continue;
            };
            let (taken, rest) = bytes.split_at(frame.left.min(bytes.len() as u64) as usize);
            bytes = rest;
            frame.left -= taken.len() as u64;
            if frame.data {
                if self.masked {
                    let mut plain = taken.to_vec();
                    for byte in &mut plain {
                        *byte ^= frame.mask[frame.at & 3];
                        frame.at += 1;
                    }
                    self.payload(&plain)?;
                } else {
                    self.payload(taken)?;
                }
            }
            if frame.left > 0 {
                self.frame = Some(frame);
                return Ok(());
            }
            if frame.data && frame.fin {
                if self.message.take() == Some(true) {
                    self.inflate(&[0, 0, 0xff, 0xff])?;
                }
                each(&std::mem::take(&mut self.text))?;
            }
        }
    }

    fn head_len(&self) -> usize {
        let Some(second) = self.head.get(1) else {
            return 2;
        };
        let length = match second & 0x7f {
            126 => 2,
            127 => 8,
            _ => 0,
        };
        2 + length + if self.masked { 4 } else { 0 }
    }

    fn start_frame(&mut self, head: &[u8]) -> Result<Frame, String> {
        let (fin, rsv1, opcode) = (head[0] & 0x80 != 0, head[0] & 0x40 != 0, head[0] & 0x0f);
        if head[0] & 0x30 != 0 || (head[1] & 0x80 != 0) != self.masked {
            return Err("websocket frame: reserved bit or mask".into());
        }
        let short = u64::from(head[1] & 0x7f);
        let (left, at) = match short {
            126 => (u64::from(u16::from_be_bytes([head[2], head[3]])), 4),
            127 => (
                u64::from_be_bytes(head[2..10].try_into().expect("eight bytes")),
                10,
            ),
            _ => (short, 2),
        };
        let mut mask = [0u8; 4];
        if self.masked {
            mask.copy_from_slice(&head[at..at + 4]);
        }
        let data = opcode < 8;
        match opcode {
            0 if self.message.is_some() && !rsv1 => {}
            1 if self.message.is_none() && (!rsv1 || self.deflate) => self.message = Some(rsv1),
            8..=10 if fin && !rsv1 && left <= 125 => {}
            _ => return Err("websocket frame: not expected here".into()),
        }
        Ok(Frame {
            left,
            mask,
            at: 0,
            data,
            fin,
        })
    }

    fn payload(&mut self, bytes: &[u8]) -> Result<(), String> {
        if bytes.is_empty() {
            return Ok(());
        }
        if self.message == Some(true) {
            return self.inflate(bytes);
        }
        self.take(bytes)
    }

    fn take(&mut self, plain: &[u8]) -> Result<(), String> {
        if self.text.len() + plain.len() > self.limit {
            return Err("websocket message too large".into());
        }
        self.text.extend_from_slice(plain);
        Ok(())
    }

    fn inflate(&mut self, mut input: &[u8]) -> Result<(), String> {
        let mut inflate = self
            .inflate
            .take()
            .unwrap_or_else(|| Decompress::new(false));
        let mut block = [0u8; BLOCK_BYTES];
        loop {
            let before = (inflate.total_in(), inflate.total_out());
            let status = inflate
                .decompress(input, &mut block, FlushDecompress::Sync)
                .map_err(|_| "websocket message: bad deflate data".to_string())?;
            let read = (inflate.total_in() - before.0) as usize;
            let written = (inflate.total_out() - before.1) as usize;
            input = &input[read..];
            self.take(&block[..written])?;
            if status == Status::StreamEnd || (read == 0 && written == 0 && !input.is_empty()) {
                return Err("websocket message: deflate stream ended".into());
            }
            if input.is_empty() && written < block.len() {
                break;
            }
        }
        self.inflate = Some(inflate);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compress, Compression, FlushCompress};

    const LIMIT: usize = 1024 * 1024;

    /// One side's compressor, which keeps its window between messages.
    struct Deflate(Compress);

    impl Deflate {
        fn message(&mut self, text: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity(text.len() + 1024);
            self.0
                .compress_vec(text, &mut out, FlushCompress::Sync)
                .unwrap();
            assert!(out.ends_with(&[0, 0, 0xff, 0xff]));
            out.truncate(out.len() - 4);
            out
        }
    }

    fn frame(first: u8, mask: Option<[u8; 4]>, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![first];
        let flag = if mask.is_some() { 0x80 } else { 0 };
        match payload.len() {
            n if n < 126 => out.push(flag | n as u8),
            n if n < 65536 => {
                out.push(flag | 126);
                out.extend((n as u16).to_be_bytes());
            }
            n => {
                out.push(flag | 127);
                out.extend((n as u64).to_be_bytes());
            }
        }
        match mask {
            Some(mask) => {
                out.extend(mask);
                out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i & 3]));
            }
            None => out.extend(payload),
        }
        out
    }

    fn read(reader: &mut Reader, bytes: &[u8], step: usize) -> Result<Vec<Vec<u8>>, String> {
        let mut messages = Vec::new();
        for part in bytes.chunks(step) {
            reader.push(part, &mut |m| {
                messages.push(m.to_vec());
                Ok(())
            })?;
        }
        Ok(messages)
    }

    #[test]
    fn reads_fragments_control_frames_and_a_window_kept_between_messages() {
        let mask = Some([7, 0, 255, 19]);
        let first = "第一条 🙂 ".repeat(20_000).into_bytes();
        let second = [b"again: ".as_slice(), &first[..5000]].concat();
        let mut deflate = Deflate(Compress::new(Compression::default(), false));
        let (a, b) = (deflate.message(&first), deflate.message(&second));
        // The second one is short only because it refers to the first.
        assert!(b.len() < 200);
        let mut wire = frame(0x41, mask, &a[..100]);
        wire.extend(frame(0x89, mask, b"ping"));
        wire.extend(frame(0x00, mask, &a[100..101]));
        wire.extend(frame(0x80, mask, &a[101..]));
        wire.extend(frame(0xc1, mask, &b));
        wire.extend(frame(0x81, mask, b"plain"));
        wire.extend(frame(0xc1, mask, &deflate.message(b"")));
        wire.extend(frame(0x88, mask, &[3, 232]));
        for step in [1, 7, 4096, usize::MAX] {
            let got = read(&mut Reader::new(true, true, LIMIT), &wire, step).unwrap();
            assert_eq!(got, [first.clone(), second.clone(), b"plain".to_vec(), vec![]]);
        }
    }

    #[test]
    fn refuses_what_it_does_not_understand() {
        let refuses = |deflate: bool, bytes: &[u8]| {
            read(&mut Reader::new(false, deflate, LIMIT), bytes, usize::MAX).unwrap_err()
        };
        for (first, name) in [
            (0x82, "binary"),
            (0xa1, "reserved bit"),
            (0x80, "continuation of nothing"),
            (0x09, "fragmented ping"),
            (0x83, "unknown opcode"),
        ] {
            assert!(refuses(true, &frame(first, None, b"x")).starts_with("websocket frame"), "{name}");
        }
        assert!(refuses(true, &frame(0x81, Some([0; 4]), b"x")).contains("mask"));
        assert!(refuses(false, &frame(0xc1, None, b"x")).contains("not expected"));
        let two = [frame(0x01, None, b"a"), frame(0x81, None, b"b")].concat();
        assert!(refuses(true, &two).contains("not expected"));
        assert!(refuses(true, &frame(0xc1, None, &[0xff; 40])).contains("deflate"));
        // 64 MiB of the same letter in a few dozen KB.
        let mut deflate = Deflate(Compress::new(Compression::best(), false));
        let bomb = frame(0xc1, None, &deflate.message(&vec![b'a'; 64 * LIMIT]));
        assert!(bomb.len() < LIMIT / 8);
        assert!(refuses(true, &bomb).contains("too large"));
        assert!(refuses(true, &frame(0x81, None, &vec![b'a'; LIMIT + 1])).contains("too large"));
    }
}
