// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Streaming Content-Encoding decoders for the upstream response body (v3 statements).
//
// The parent chooses which `Accept-Encoding` to send; the upstream picks one coding; this module
// only implements the four HTTP codings (gzip, deflate, br, zstd), so changing the offered list
// never changes the enclave. Every decoder is push-based and returns every byte it can decode as
// soon as it can (a streamed SSE response must not be held back), with a fixed memory bound:
//   - gzip / deflate: 32 KiB window (DEFLATE).
//   - br: at most a 16 MiB window; large-window brotli (not an HTTP coding) is rejected.
//   - zstd: at most an 8 MiB window (RFC 9659); a frame declaring more is rejected. Decoded with
//     the reference libzstd (bundled C source), which emits output as it decodes.
// The decoded total is bounded by the caller (`MAX_RESP`).

use flate2::write::{MultiGzDecoder, ZlibDecoder};
use std::io::Write;
use zstd::stream::raw::{DParameter, Decoder as ZstdDecoder, InBuffer, Operation, OutBuffer};

/// Largest zstd window accepted for the `zstd` content coding (RFC 9659 §3): 2^23 = 8 MiB.
pub const ZSTD_MAX_WINDOW_LOG: u32 = 23;
const ZSTD_OUT_CHUNK: usize = 64 * 1024;
const BROTLI_BUFFER: usize = 16 * 1024;

pub const UNSUPPORTED_ENCODING_CODE: &str = "upstream_response_encoding_unsupported";

/// The coding named by a `Content-Encoding` header value. `None` = identity (no coding).
/// A coding outside the four, or a list of codings, is an error.
pub fn parse_content_encoding(value: Option<&str>) -> Result<Option<Coding>, String> {
    let v = match value {
        None => return Ok(None),
        Some(v) => v.trim().to_ascii_lowercase(),
    };
    match v.as_str() {
        "" | "identity" => Ok(None),
        "gzip" => Ok(Some(Coding::Gzip)),
        "deflate" => Ok(Some(Coding::Deflate)),
        "br" => Ok(Some(Coding::Br)),
        "zstd" => Ok(Some(Coding::Zstd)),
        other => Err(format!(
            "{}: {}",
            UNSUPPORTED_ENCODING_CODE,
            other.chars().take(60).collect::<String>()
        )),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coding {
    Gzip,
    Deflate,
    Br,
    Zstd,
}

pub enum BodyDecoder {
    Gzip(MultiGzDecoder<CappedSink>),
    Deflate(ZlibDecoder<CappedSink>),
    Br(Box<brotli_decompressor::DecompressorWriter<CappedSink>>),
    Zstd(Box<ZstdStream>),
    /// A decoder that could not be created (allocation failure): every call fails.
    Failed(String),
}

pub const OUTPUT_LIMIT_MESSAGE: &str = "解码后响应体超过上限";

/// Where the write-based decoders put their output. It refuses to grow past `limit`, so a few
/// compressed bytes cannot expand without bound inside one call (brotli turns 14 bytes into 2 MiB)
/// before the caller's response-size limit gets to see them.
#[derive(Default)]
pub struct CappedSink {
    buf: Vec<u8>,
    limit: usize,
}

impl Write for CappedSink {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if data.len() > self.limit - self.buf.len() {
            return Err(std::io::Error::other(OUTPUT_LIMIT_MESSAGE));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl CappedSink {
    fn arm(&mut self, limit: usize) {
        self.buf.clear();
        self.limit = limit;
    }

    fn take(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buf)
    }
}

impl BodyDecoder {
    pub fn new(coding: Coding) -> BodyDecoder {
        match coding {
            Coding::Gzip => BodyDecoder::Gzip(MultiGzDecoder::new(CappedSink::default())),
            // HTTP `deflate` is the zlib format (RFC 9110 §8.4.1.2).
            Coding::Deflate => BodyDecoder::Deflate(ZlibDecoder::new(CappedSink::default())),
            Coding::Br => BodyDecoder::Br(Box::new(brotli_decompressor::DecompressorWriter::new(
                CappedSink::default(),
                BROTLI_BUFFER,
            ))),
            Coding::Zstd => match ZstdStream::new() {
                Ok(z) => BodyDecoder::Zstd(Box::new(z)),
                Err(e) => BodyDecoder::Failed(e),
            },
        }
    }

    /// Feeds encoded bytes; returns the decoded bytes available so far, at most `limit` of them
    /// (more is an error: the response is over the caller's size limit).
    pub fn push(&mut self, input: &[u8], limit: usize) -> Result<Vec<u8>, String> {
        match self {
            BodyDecoder::Gzip(d) => {
                d.get_mut().arm(limit);
                d.write_all(input).map_err(|e| format!("gzip 解码失败: {e}"))?;
                d.flush().map_err(|e| format!("gzip 解码失败: {e}"))?;
                Ok(d.get_mut().take())
            }
            BodyDecoder::Deflate(d) => {
                d.get_mut().arm(limit);
                d.write_all(input).map_err(|e| format!("deflate 解码失败: {e}"))?;
                d.flush().map_err(|e| format!("deflate 解码失败: {e}"))?;
                Ok(d.get_mut().take())
            }
            BodyDecoder::Br(d) => {
                d.get_mut().arm(limit);
                d.write_all(input).map_err(|e| format!("br 解码失败: {e}"))?;
                d.flush().map_err(|e| format!("br 解码失败: {e}"))?;
                Ok(d.get_mut().take())
            }
            BodyDecoder::Zstd(d) => d.push(input, limit),
            BodyDecoder::Failed(e) => Err(e.clone()),
        }
    }

    /// Ends the body: returns the last decoded bytes (at most `limit`), or an error if the encoded
    /// body stopped short.
    pub fn finish(self, limit: usize) -> Result<Vec<u8>, String> {
        match self {
            BodyDecoder::Gzip(mut d) => {
                d.get_mut().arm(limit);
                let mut sink = d.finish().map_err(|e| format!("gzip 结尾不完整: {e}"))?;
                Ok(sink.take())
            }
            BodyDecoder::Deflate(mut d) => {
                d.get_mut().arm(limit);
                let mut sink = d.finish().map_err(|e| format!("deflate 结尾不完整: {e}"))?;
                Ok(sink.take())
            }
            BodyDecoder::Br(mut d) => {
                d.get_mut().arm(limit);
                d.close().map_err(|e| format!("br 结尾不完整: {e}"))?;
                Ok(d.get_mut().take())
            }
            BodyDecoder::Zstd(d) => d.finish(),
            BodyDecoder::Failed(e) => Err(e),
        }
    }
}

/// Push-based zstd decoding with libzstd's streaming decoder. Concatenated frames and skippable
/// frames are accepted; `finish` fails if the body stopped inside a frame.
pub struct ZstdStream {
    decoder: ZstdDecoder<'static>,
    /// libzstd's hint after the last call: 0 = the last frame is complete.
    remaining: usize,
}

impl ZstdStream {
    pub fn new() -> Result<ZstdStream, String> {
        let mut decoder = ZstdDecoder::new().map_err(|e| format!("zstd 初始化失败: {e}"))?;
        decoder
            .set_parameter(DParameter::WindowLogMax(ZSTD_MAX_WINDOW_LOG))
            .map_err(|e| format!("zstd 初始化失败: {e}"))?;
        Ok(ZstdStream {
            decoder,
            remaining: 0,
        })
    }

    pub fn push(&mut self, input: &[u8], limit: usize) -> Result<Vec<u8>, String> {
        // Each call drains libzstd's output completely, so empty input has nothing to give; calling
        // it anyway would overwrite the end-of-frame hint with the next frame's header size.
        if input.is_empty() {
            return Ok(Vec::new());
        }
        let mut src = InBuffer::around(input);
        let mut out = Vec::new();
        let mut chunk = vec![0u8; ZSTD_OUT_CHUNK];
        loop {
            let read_before = src.pos();
            let (hint, written) = {
                let mut dst = OutBuffer::around(&mut chunk[..]);
                let hint = self
                    .decoder
                    .run(&mut src, &mut dst)
                    .map_err(|e| format!("zstd 解码失败: {e}"))?;
                (hint, dst.pos())
            };
            // A call that neither read nor wrote anything (draining after a full chunk that ended
            // exactly at a frame end) reports the next frame's header size: keep the last hint.
            if src.pos() > read_before || written > 0 {
                self.remaining = hint;
            }
            if written > limit - out.len() {
                return Err(format!("zstd 解码失败: {OUTPUT_LIMIT_MESSAGE}"));
            }
            out.extend_from_slice(&chunk[..written]);
            // A full output chunk may leave decoded bytes inside libzstd: call again.
            if src.pos() == input.len() && written < chunk.len() {
                return Ok(out);
            }
        }
    }

    pub fn finish(self) -> Result<Vec<u8>, String> {
        if self.remaining != 0 {
            return Err("zstd 结尾不完整".into());
        }
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const SAMPLE: &[u8] = b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-opus-5-6\"}}\n\nevent: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"hello\"}}\n\n";

    fn large_sample() -> Vec<u8> {
        let mut v = Vec::new();
        for i in 0..20_000u32 {
            v.extend_from_slice(format!("data: {{\"i\":{i},\"t\":\"{}\"}}\n\n", i % 97).as_bytes());
        }
        v
    }

    fn decode_in_pieces(coding: Coding, encoded: &[u8], piece: usize) -> Result<Vec<u8>, String> {
        let mut d = BodyDecoder::new(coding);
        let mut out = Vec::new();
        for c in encoded.chunks(piece) {
            out.extend(d.push(c, usize::MAX)?);
        }
        out.extend(d.finish(usize::MAX)?);
        Ok(out)
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn zlib(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn zstd(data: &[u8]) -> Vec<u8> {
        zstd::stream::encode_all(data, 3).unwrap()
    }

    #[test]
    fn content_encoding_names() {
        assert_eq!(parse_content_encoding(None).unwrap(), None);
        assert_eq!(parse_content_encoding(Some("identity")).unwrap(), None);
        assert_eq!(parse_content_encoding(Some(" GZIP ")).unwrap(), Some(Coding::Gzip));
        assert_eq!(parse_content_encoding(Some("br")).unwrap(), Some(Coding::Br));
        assert_eq!(parse_content_encoding(Some("zstd")).unwrap(), Some(Coding::Zstd));
        assert_eq!(parse_content_encoding(Some("deflate")).unwrap(), Some(Coding::Deflate));
        let err = parse_content_encoding(Some("gzip, br")).unwrap_err();
        assert!(err.starts_with(UNSUPPORTED_ENCODING_CODE));
        assert!(parse_content_encoding(Some("compress")).is_err());
    }

    #[test]
    fn gzip_and_deflate_round_trip_in_any_piece_size() {
        let big = large_sample();
        for data in [SAMPLE, big.as_slice()] {
            for piece in [1, 7, 4096, usize::MAX] {
                assert_eq!(decode_in_pieces(Coding::Gzip, &gzip(data), piece).unwrap(), data);
                assert_eq!(decode_in_pieces(Coding::Deflate, &zlib(data), piece).unwrap(), data);
            }
        }
    }

    #[test]
    fn gzip_accepts_concatenated_members() {
        let mut two = gzip(b"first ");
        two.extend(gzip(b"second"));
        assert_eq!(decode_in_pieces(Coding::Gzip, &two, 5).unwrap(), b"first second");
    }

    #[test]
    fn zstd_round_trip_in_any_piece_size() {
        let big = large_sample();
        for data in [SAMPLE, big.as_slice()] {
            let encoded = zstd(data);
            for piece in [1, 13, 4096, usize::MAX] {
                assert_eq!(decode_in_pieces(Coding::Zstd, &encoded, piece).unwrap(), data);
            }
        }
    }

    #[test]
    fn zstd_decodes_libzstd_output_with_a_checksum() {
        // Node `zlib.zstdCompressSync(line.repeat(3), { checksumFlag: 1 })` (libzstd).
        let encoded: &[u8] = &[
            0x28, 0xb5, 0x2f, 0xfd, 0x24, 0xf0, 0x35, 0x02, 0x00, 0x44, 0x03, 0x64, 0x61, 0x74,
            0x61, 0x3a, 0x20, 0x7b, 0x22, 0x74, 0x79, 0x70, 0x65, 0x22, 0x3a, 0x22, 0x63, 0x6f,
            0x6e, 0x74, 0x65, 0x6e, 0x74, 0x5f, 0x62, 0x6c, 0x6f, 0x63, 0x6b, 0x5f, 0x64, 0x65,
            0x6c, 0x74, 0x61, 0x22, 0x2c, 0x22, 0x3a, 0x74, 0x65, 0x78, 0x74, 0x22, 0x3a, 0x22,
            0x68, 0x69, 0x22, 0x7d, 0x7d, 0x0a, 0x0a, 0x05, 0x00, 0x9d, 0x29, 0x10, 0xc2, 0xb4,
            0x00, 0xa8, 0x42, 0x49, 0x95, 0xdb, 0x0d, 0xe5, 0x09, 0x95, 0x9b, 0x02, 0xa0,
        ];
        let line = "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n";
        for piece in [1, 5, usize::MAX] {
            assert_eq!(
                decode_in_pieces(Coding::Zstd, encoded, piece).unwrap(),
                line.repeat(3).as_bytes()
            );
        }
        let mut corrupt = encoded.to_vec();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xff;
        assert!(decode_in_pieces(Coding::Zstd, &corrupt, usize::MAX).is_err());
    }

    #[test]
    fn zstd_accepts_concatenated_and_skippable_frames() {
        let mut v = zstd(b"one ");
        v.extend_from_slice(&0x184D_2A5Au32.to_le_bytes());
        v.extend_from_slice(&3u32.to_le_bytes());
        v.extend_from_slice(b"xyz");
        v.extend(zstd(b"two"));
        assert_eq!(decode_in_pieces(Coding::Zstd, &v, 2).unwrap(), b"one two");
    }

    #[test]
    fn zstd_rejects_a_window_over_8_mib() {
        // Frame header: magic, descriptor (no single segment, no checksum), window descriptor
        // exponent 14 => 2^(10+14) = 16 MiB.
        let mut v = 0xFD2F_B528u32.to_le_bytes().to_vec();
        v.push(0x00);
        v.push(14 << 3);
        v.extend_from_slice(&[0x01, 0x00, 0x00]); // last raw block of size 0
        assert!(decode_in_pieces(Coding::Zstd, &v, usize::MAX).is_err());
        // The same frame declaring 8 MiB (exponent 13) is accepted.
        v[5] = 13 << 3;
        assert_eq!(decode_in_pieces(Coding::Zstd, &v, usize::MAX).unwrap(), b"");
    }

    const EVENT_1: &[u8] = b"data: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"hi\"}}\n\n";
    const EVENT_2: &[u8] = b"data: {\"type\":\"message_stop\"}\n\n";

    /// A server that flushes after the first event: the decoder must hand that event out from
    /// the first part alone, not wait for the end of the stream.
    fn assert_first_part_decodes_at_once(coding: Coding, first: &[u8], rest: &[u8], first_plain: &[u8]) {
        let mut d = BodyDecoder::new(coding);
        assert_eq!(d.push(first, usize::MAX).unwrap(), first_plain, "{coding:?} held output back");
        let mut tail = d.push(rest, usize::MAX).unwrap();
        tail.extend(d.finish(usize::MAX).unwrap());
        assert_eq!(tail, EVENT_2, "{coding:?}");
    }

    #[test]
    fn flushed_output_is_not_held_back() {
        let first_plain = EVENT_1.repeat(4);

        let mut g = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        g.write_all(&first_plain).unwrap();
        g.flush().unwrap(); // Z_SYNC_FLUSH
        let first = g.get_ref().clone();
        g.write_all(EVENT_2).unwrap();
        let all = g.finish().unwrap();
        assert_first_part_decodes_at_once(Coding::Gzip, &first, &all[first.len()..], &first_plain);

        let mut z = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
        z.write_all(&first_plain).unwrap();
        z.flush().unwrap(); // ZSTD_e_flush
        let first = z.get_ref().clone();
        z.write_all(EVENT_2).unwrap();
        let all = z.finish().unwrap();
        assert_first_part_decodes_at_once(Coding::Zstd, &first, &all[first.len()..], &first_plain);

        // Node `createBrotliCompress()`: write(EVENT_1 x4), flush(BROTLI_OPERATION_FLUSH), end(EVENT_2).
        let br_first: &[u8] = &[
            0x8b, 0x77, 0x00, 0x68, 0x9c, 0x07, 0xb6, 0xcb, 0xb4, 0x8d, 0xb9, 0x34, 0x34, 0x38,
            0xa5, 0x77, 0x22, 0x5f, 0x2b, 0xb0, 0xe8, 0xf4, 0x49, 0x11, 0x9d, 0xbd, 0x04, 0x41,
            0x4b, 0x8b, 0x2f, 0xc7, 0xb8, 0x81, 0x79, 0x1d, 0xec, 0x5e, 0x36, 0xc1, 0x3d, 0xe0,
            0xe2, 0xa4, 0x70, 0x28, 0x85, 0xb4, 0x6c, 0xbf, 0xa2, 0xd5, 0xd2, 0xdf, 0x21, 0xb8,
            0x05, 0x70, 0xae, 0xf6, 0x60, 0x1b,
        ];
        let br_rest: &[u8] = &[
            0xe1, 0x01, 0x80, 0xdf, 0x48, 0x8d, 0xd4, 0xda, 0xb3, 0x6a, 0x85, 0xb7, 0x39, 0x3a,
            0xf5, 0x05, 0x07, 0x13, 0x39, 0x69, 0x0b, 0x98, 0x02, 0xb9, 0xd0, 0xeb, 0x85, 0x57,
            0xb0, 0xbd, 0xb6, 0x01,
        ];
        assert_first_part_decodes_at_once(Coding::Br, br_first, br_rest, &first_plain);
    }

    #[test]
    fn one_call_never_returns_more_than_its_limit() {
        // Node `brotliCompressSync(Buffer.alloc(2 MiB))`: 14 bytes.
        let br_bomb: &[u8] = &[
            0x9b, 0xff, 0xff, 0x1f, 0xf8, 0x27, 0x00, 0xe2, 0xb1, 0x40, 0x20, 0xf7, 0xfe, 0x03,
        ];
        let zeros = vec![0u8; 2 * 1024 * 1024];
        let cases: [(Coding, Vec<u8>); 4] = [
            (Coding::Br, br_bomb.to_vec()),
            (Coding::Gzip, gzip(&zeros)),
            (Coding::Deflate, zlib(&zeros)),
            (Coding::Zstd, zstd(&zeros)),
        ];
        for (coding, encoded) in cases {
            let mut d = BodyDecoder::new(coding);
            let err = d.push(&encoded, 1024 * 1024).unwrap_err();
            assert!(err.contains(OUTPUT_LIMIT_MESSAGE), "{coding:?}: {err}");
            let mut d = BodyDecoder::new(coding);
            let mut out = d.push(&encoded, zeros.len()).unwrap();
            out.extend(d.finish(zeros.len() - out.len()).unwrap());
            assert_eq!(out.len(), zeros.len(), "{coding:?}");
        }
    }

    #[test]
    fn truncated_bodies_fail() {
        let g = gzip(SAMPLE);
        assert!(decode_in_pieces(Coding::Gzip, &g[..g.len() - 6], 64).is_err());
        let z = zstd(SAMPLE);
        assert!(decode_in_pieces(Coding::Zstd, &z[..z.len() - 2], 64).is_err());
    }

    #[test]
    fn brotli_decodes_a_known_stream() {
        // Node `zlib.brotliCompressSync('hello hello hello')`, fixed so the test needs no encoder crate.
        let encoded: &[u8] = &[
            0x1b, 0x10, 0x00, 0xf8, 0x8d, 0x94, 0x6e, 0xde, 0x44, 0x55, 0x86, 0x96, 0x6c, 0x20,
            0x6f, 0x01, 0x4f, 0x1c, 0x60, 0x1c,
        ];
        for piece in [1, 3, usize::MAX] {
            assert_eq!(
                decode_in_pieces(Coding::Br, encoded, piece).unwrap(),
                b"hello hello hello"
            );
        }
        assert!(decode_in_pieces(Coding::Br, &encoded[..encoded.len() - 1], 4).is_err());
    }
}
