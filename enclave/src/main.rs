// SPDX-License-Identifier: MIT OR Apache-2.0

use aws_nitro_enclaves_nsm_api::api::{Request, Response};
use aws_nitro_enclaves_nsm_api::driver::{nsm_init, nsm_process_request};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signer, SigningKey};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use serde::Deserialize;
use serde_bytes::ByteBuf;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use vsock::{VsockAddr, VsockListener, VsockStream};

mod egress_boring;
mod egress_openssl;
mod egress_rustls_aws_lc;
mod h2_client;
use attest::body_decode::{self, BodyDecoder, Coding};
use attest::extract::{Extracted, Extractor};
use attest::statement::{build_v3_statement, path_no_query, statement_base, StatementFields, DOMAIN_V2};
use attest::tls_profile;

trait ReadWrite: Read + Write {}
impl<T: Read + Write + ?Sized> ReadWrite for T {}

fn decode_profile(head: &ReqHead) -> Option<tls_profile::TlsProfile> {
    tls_profile::decode(&B64.decode(head.tls_spec.as_deref()?).ok()?).ok()
}

const VMADDR_CID_ANY: u32 = 0xFFFF_FFFF;
const PARENT_CID: u32 = 3;
const PORT: u32 = 5005;

const MAX_HEAD: usize = 64 * 1024;
const MAX_RESP: usize = 64 * 1024 * 1024;
const MAX_REQ_HEAD: usize = 1024 * 1024;
const MAX_REQ_FRAME: usize = 100 * 1024 * 1024;
// Platform owns the 1800s response-idle classification. These measured-image
// guards sit 60s above it so they clean up only if the relay fails to do so.
const CONTROL_IO_TIMEOUT: Duration = Duration::from_secs(1860);
const UPSTREAM_IO_TIMEOUT: Duration = Duration::from_secs(1860);
const ADMIN_TIMEOUT: Duration = Duration::from_secs(2);

const N_WORKERS: usize = 384;
const QUEUE_CAP: usize = 256;
const METRICS_PORT: u32 = 5006;

const REQ_HEAD: u8 = 0x01;
const REQ_BODY: u8 = 0x02;
const RESP_HEAD: u8 = 0x10;
const RESP_CHUNK: u8 = 0x11;
const RESP_TRAILER: u8 = 0x12;
const STATS: u8 = 0x20;
const ERR: u8 = 0x1f;
pub(crate) const UPSTREAM_RESPONSE_STATUS_MISSING_CODE: &str = "upstream_response_status_missing";

fn upstream_response_status_missing(message: impl AsRef<str>) -> String {
    format!(
        "{}: {}",
        UPSTREAM_RESPONSE_STATUS_MISSING_CODE,
        message.as_ref()
    )
}

/// Errors raised after the request reached the upstream carry a code, so the parent does not
/// replay the request through a non-attested path.
const FAIL_CLOSED_CODES: [&str; 2] = [
    UPSTREAM_RESPONSE_STATUS_MISSING_CODE,
    body_decode::UNSUPPORTED_ENCODING_CODE,
];

fn error_frame_payload(error: &str) -> Value {
    for code in FAIL_CLOSED_CODES {
        if let Some(message) = error
            .strip_prefix(code)
            .and_then(|rest| rest.strip_prefix(": "))
        {
            return json!({ "code": code, "message": message });
        }
    }
    json!({ "code": "enclave", "message": error })
}

#[derive(Deserialize)]
struct Upstream {
    host: String,
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    // Ordered, case-preserving outgoing header template. When present it takes
    // precedence over `headers`: headers are emitted verbatim in this exact order
    // and case. Bearer `authorization` and `content-length` entries use
    // empty-value sentinels filled in here (token / actual body length); a
    // non-Bearer authorization entry may carry its raw value. Loosely typed:
    // each item must be exactly [name, value], otherwise it is rejected and the
    // build falls back to the `headers` map path.
    #[serde(default, rename = "headersOrdered")]
    headers_ordered: Option<Vec<Vec<String>>>,
}

#[derive(Deserialize)]
struct ReqHead {
    nonce: String,
    egress_port: u32,
    upstream: Upstream,
    token: Option<String>,
    #[serde(default)]
    tls_seed: Option<String>,
    #[serde(default)]
    tls_spec: Option<String>,
    // 3 = sign a `tee-exchange-v3` statement: decode the response Content-Encoding, hash the
    // decoded body and apply `extract`. Absent (older parents) = the v2 behaviour, unchanged.
    #[serde(default)]
    statement_version: Option<u32>,
    #[serde(default)]
    extract: Option<ExtractSpec>,
}

/// Extraction rules chosen by the parent for this request (grammar in extract.rs).
#[derive(Deserialize, Default)]
struct ExtractSpec {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    text: Option<String>,
}

impl ReqHead {
    fn v3(&self) -> bool {
        self.statement_version == Some(3)
    }
}

fn read_frame<R: Read>(r: &mut R, max: usize) -> std::io::Result<(u8, Vec<u8>)> {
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

fn write_frame<W: Write>(w: &mut W, t: u8, data: &[u8]) -> std::io::Result<()> {
    let mut hdr = [0u8; 5];
    hdr[0] = t;
    hdr[1..].copy_from_slice(&(data.len() as u32).to_be_bytes());
    w.write_all(&hdr)?;
    w.write_all(data)?;
    Ok(())
}

struct AttestedH2Sink<'a> {
    control: &'a mut VsockStream,
    head: &'a ReqHead,
    body: Option<ResponseBody>,
    content_type: String,
}

impl h2_client::H2ResponseSink for AttestedH2Sink<'_> {
    fn on_head(&mut self, status: u16, headers: &[(String, String)]) -> Result<(), String> {
        let mut content_encoding: Option<String> = None;
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("content-type") {
                self.content_type = value.clone();
            } else if name.eq_ignore_ascii_case("content-encoding") {
                content_encoding = Some(value.clone());
            }
        }
        let coding = response_coding(self.head, content_encoding.as_deref())?;
        let mut response_headers = serde_json::Map::new();
        for (name, value) in headers {
            if forwarded_header(name, coding.is_some()) {
                response_headers.insert(name.clone(), Value::String(value.clone()));
            }
        }
        self.body = Some(ResponseBody::new(self.head, coding, &self.content_type));
        write_frame(
            self.control,
            RESP_HEAD,
            json!({ "status": status, "headers": Value::Object(response_headers) })
                .to_string()
                .as_bytes(),
        )
        .map_err(|e| format!("写 h2 RESP_HEAD: {e}"))
    }

    fn on_chunk(&mut self, chunk: &[u8]) -> Result<(), String> {
        let control = &mut *self.control;
        let body = self
            .body
            .as_mut()
            .ok_or_else(|| "h2 响应体先于响应头".to_string())?;
        body.feed(chunk, &mut |bytes| {
            write_frame(control, RESP_CHUNK, bytes).map_err(|e| format!("写 h2 RESP_CHUNK: {e}"))
        })
    }
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{:02x}", x));
    }
    s
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    (0..=hay.len() - needle.len()).find(|&i| &hay[i..i + needle.len()] == needle)
}

fn no_crlf(s: &str) -> bool {
    !s.bytes().any(|b| b == b'\r' || b == b'\n')
}

/// What the enclave does with the upstream response body: decode it (v3, when the upstream
/// used a Content-Encoding), hash and extract over the decoded bytes, and forward those.
/// For v2 the bytes pass through untouched and only the hash runs, as before.
struct ResponseBody {
    decoder: Option<BodyDecoder>,
    extractor: Option<Extractor>,
    hasher: Sha256,
    encoded_seen: bool,
    decoded_total: usize,
}

impl ResponseBody {
    fn new(head: &ReqHead, coding: Option<Coding>, content_type: &str) -> ResponseBody {
        let v3 = head.v3();
        let rules = head.extract.as_ref();
        ResponseBody {
            decoder: if v3 { coding.map(BodyDecoder::new) } else { None },
            extractor: v3.then(|| {
                Extractor::new(
                    rules.and_then(|r| r.model.as_deref()),
                    rules.and_then(|r| r.text.as_deref()),
                    content_type,
                )
            }),
            hasher: Sha256::new(),
            encoded_seen: false,
            decoded_total: 0,
        }
    }

    fn observe(
        &mut self,
        bytes: &[u8],
        emit: &mut dyn FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<(), String> {
        if bytes.is_empty() {
            return Ok(());
        }
        self.decoded_total += bytes.len();
        if self.decoded_total > MAX_RESP {
            return Err("解码后响应体超过上限".into());
        }
        self.hasher.update(bytes);
        if let Some(x) = self.extractor.as_mut() {
            x.push(bytes);
        }
        emit(bytes)
    }

    fn feed(
        &mut self,
        encoded: &[u8],
        emit: &mut dyn FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<(), String> {
        if !encoded.is_empty() {
            self.encoded_seen = true;
        }
        match self.decoder.as_mut() {
            None => self.observe(encoded, emit),
            Some(d) => {
                let out = d.push(encoded, MAX_RESP - self.decoded_total)?;
                self.observe(&out, emit)
            }
        }
    }

    /// Returns the response hash (hex) and, for v3, the extraction results.
    fn finish(
        mut self,
        emit: &mut dyn FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<(String, Option<Extracted>), String> {
        if let Some(d) = self.decoder.take() {
            // An empty body (HEAD, 204, 304) carries a coding header but no coded stream.
            if self.encoded_seen {
                let tail = d.finish(MAX_RESP - self.decoded_total)?;
                self.observe(&tail, emit)?;
            }
        }
        Ok((
            hex(&self.hasher.finalize()),
            self.extractor.map(Extractor::finish),
        ))
    }
}

/// Response headers forwarded to the parent: once the enclave has decoded the body, the coding
/// and the coded length no longer describe the forwarded bytes.
fn forwarded_header(name: &str, decoded: bool) -> bool {
    !(decoded
        && (name.eq_ignore_ascii_case("content-encoding")
            || name.eq_ignore_ascii_case("content-length")))
}

/// The coding the enclave will decode, or None (v2, or no coding).
fn response_coding(head: &ReqHead, content_encoding: Option<&str>) -> Result<Option<Coding>, String> {
    if !head.v3() {
        return Ok(None);
    }
    body_decode::parse_content_encoding(content_encoding)
}

/// Validate the caller-provided ordered header template: each item must be exactly
/// [name, value]; any malformed item yields None (caller falls back to the map path).
fn parse_headers_ordered(v: &Option<Vec<Vec<String>>>) -> Option<Vec<(String, String)>> {
    let arr = v.as_ref()?;
    let mut out = Vec::with_capacity(arr.len());
    for pair in arr {
        if pair.len() != 2 {
            return None;
        }
        out.push((pair[0].clone(), pair[1].clone()));
    }
    Some(out)
}

/// Assemble the HTTP/1.1 request head verbatim from the ordered template
/// (exact order and case, no sorting, no lowercasing). The `authorization` slot is
/// filled from the token as Bearer when present; otherwise a non-empty raw value is
/// preserved for provider-specific schemes such as Zhipu's bare API key. The
/// `content-length` slot is filled with the actual body length. `transfer-encoding`
/// is stripped. Safety net: if the template omits host / content-length they are
/// appended so the request stays well-formed. `connection` is NOT hard-coded here —
/// it is carried by the template when provided.
fn build_request_head_ordered(
    norm_method: &str,
    path: &str,
    host: &str,
    ordered: &[(String, String)],
    token: Option<&str>,
    body_len: usize,
) -> String {
    let mut s = format!("{} {} HTTP/1.1\r\n", norm_method, path);
    let mut host_seen = false;
    let mut clen_seen = false;
    for (k, v) in ordered {
        if k.eq_ignore_ascii_case("authorization") {
            if let Some(t) = token {
                s.push_str(&format!("{}: Bearer {}\r\n", k, t));
            } else if !v.is_empty() {
                s.push_str(&format!("{}: {}\r\n", k, v));
            }
        } else if k.eq_ignore_ascii_case("content-length") {
            s.push_str(&format!("{}: {}\r\n", k, body_len));
            clen_seen = true;
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            // strip: a fixed-length body must not carry TE (matches the map path)
        } else {
            if k.eq_ignore_ascii_case("host") {
                host_seen = true;
            }
            s.push_str(&format!("{}: {}\r\n", k, v));
        }
    }
    if !host_seen {
        s.push_str(&format!("host: {}\r\n", host));
    }
    if !clen_seen {
        s.push_str(&format!("content-length: {}\r\n", body_len));
    }
    s.push_str("\r\n");
    s
}

/// Assemble the legacy map-path HTTP/1.1 head. Header iteration order remains
/// the BTreeMap order supplied by the caller. Bearer token injection wins over
/// any raw authorization value; without a token, a non-empty raw value is kept.
fn build_request_head_unordered(
    norm_method: &str,
    path: &str,
    host: &str,
    headers: &BTreeMap<String, String>,
    token: Option<&str>,
    body_len: usize,
) -> String {
    let mut req = format!("{} {} HTTP/1.1\r\n", norm_method, path);
    req.push_str(&format!("host: {}\r\n", host));
    for (k, v) in headers {
        let lk = k.to_lowercase();
        if lk == "authorization" {
            if token.is_none() && !v.is_empty() {
                req.push_str(&format!("{}: {}\r\n", k, v));
            }
            continue;
        }
        if lk == "host"
            || lk == "content-length"
            || lk == "connection"
            || lk == "transfer-encoding"
            || lk == "te"
            || lk == "trailer"
            || lk == "upgrade"
            || lk == "proxy-connection"
            || lk == "keep-alive"
        {
            continue;
        }
        req.push_str(&format!("{}: {}\r\n", k, v));
    }
    if let Some(tok) = token {
        req.push_str(&format!("authorization: Bearer {}\r\n", tok));
    }
    req.push_str(&format!("content-length: {}\r\n", body_len));
    req.push_str("connection: close\r\n\r\n");
    req
}

struct Headers {
    status: u16,
    content_type: Option<String>,
    chunked: bool,
    content_length: Option<usize>,
    headers: BTreeMap<String, String>,
}

fn parse_headers(head: &[u8]) -> Result<Headers, String> {
    let s = String::from_utf8_lossy(head);
    let mut lines = s.split("\r\n");
    let status: u16 = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or("状态行解析失败")?;
    let mut content_type = None;
    let mut chunked = false;
    let mut content_length = None;
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    for line in lines {
        if let Some(idx) = line.find(':') {
            let k = line[..idx].trim().to_lowercase();
            let v = line[idx + 1..].trim().to_string();
            match k.as_str() {
                "content-type" => content_type = Some(v.clone()),
                "transfer-encoding" if v.to_lowercase().contains("chunked") => chunked = true,
                "content-length" => content_length = v.parse().ok(),
                _ => {}
            }
            match headers.get_mut(&k) {
                Some(existing) => {
                    existing.push_str(", ");
                    existing.push_str(&v);
                }
                None => {
                    headers.insert(k, v);
                }
            }
        }
    }
    Ok(Headers {
        status,
        content_type,
        chunked,
        content_length,
        headers,
    })
}

fn read_until_headers<R: Read + ?Sized>(tls: &mut R) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(pos) = find(&buf, b"\r\n\r\n") {
            let leftover = buf[pos + 4..].to_vec();
            buf.truncate(pos);
            return Ok((buf, leftover));
        }
        if buf.len() > MAX_HEAD {
            return Err("响应头超过上限".into());
        }
        match tls.read(&mut tmp) {
            Ok(0) => return Err("读响应头时连接关闭".into()),
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(ref e) if e.kind() == ErrorKind::UnexpectedEof => return Err("读响应头 EOF".into()),
            Err(e) => return Err(format!("读响应头失败: {}", e)),
        }
    }
}

fn stream_chunked<R: Read + ?Sized, F: FnMut(&[u8]) -> Result<(), String>>(
    mut buf: Vec<u8>,
    tls: &mut R,
    mut sink: F,
) -> Result<(), String> {
    let mut tmp = [0u8; 16384];
    let mut total = 0usize;
    loop {
        let p = loop {
            if let Some(p) = find(&buf, b"\r\n") {
                break p;
            }
            let n = tls
                .read(&mut tmp)
                .map_err(|e| format!("读 chunk 头失败: {}", e))?;
            if n == 0 {
                return Err("chunked 提前 EOF".into());
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let size = usize::from_str_radix(
            String::from_utf8_lossy(&buf[..p])
                .trim()
                .split(';')
                .next()
                .unwrap_or("0")
                .trim(),
            16,
        )
        .map_err(|_| "chunk size 解析失败".to_string())?;
        buf.drain(..p + 2);
        if size == 0 {
            break;
        }
        total += size;
        if total > MAX_RESP {
            return Err("响应体超过上限".into());
        }
        while buf.len() < size + 2 {
            let n = tls
                .read(&mut tmp)
                .map_err(|e| format!("读 chunk 体失败: {}", e))?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let take = size.min(buf.len());
        sink(&buf[..take])?;
        buf.drain(..take);
        if buf.len() >= 2 && &buf[..2] == b"\r\n" {
            buf.drain(..2);
        }
    }
    Ok(())
}

fn stream_plain<R: Read + ?Sized, F: FnMut(&[u8]) -> Result<(), String>>(
    initial: Vec<u8>,
    tls: &mut R,
    content_length: Option<usize>,
    mut sink: F,
) -> Result<(), String> {
    let mut total = 0usize;
    let mut tmp = [0u8; 16384];
    if let Some(cl) = content_length {
        if cl > MAX_RESP {
            return Err("响应体超过上限".into());
        }
        let initial_body = initial.len().min(cl);
        if initial_body > 0 {
            total += initial_body;
            sink(&initial[..initial_body])?;
        }
        while total < cl {
            let remaining = cl - total;
            let limit = remaining.min(tmp.len());
            match tls.read(&mut tmp[..limit]) {
                Ok(0) => {
                    return Err(format!(
                        "content-length 响应提前 EOF: got {} of {}",
                        total, cl
                    ));
                }
                Ok(n) => {
                    total += n;
                    sink(&tmp[..n])?;
                }
                Err(ref e)
                    if e.kind() == ErrorKind::UnexpectedEof
                        || e.kind() == ErrorKind::ConnectionAborted =>
                {
                    return Err(format!(
                        "content-length 响应提前 EOF: got {} of {}",
                        total, cl
                    ));
                }
                Err(e) => return Err(format!("读响应体失败: {}", e)),
            }
        }
        return Ok(());
    }

    if !initial.is_empty() {
        total += initial.len();
        if total > MAX_RESP {
            return Err("响应体超过上限".into());
        }
        sink(&initial)?;
    }
    loop {
        match tls.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                if total > MAX_RESP {
                    return Err("响应体超过上限".into());
                }
                sink(&tmp[..n])?;
            }
            Err(ref e)
                if e.kind() == ErrorKind::UnexpectedEof
                    || e.kind() == ErrorKind::ConnectionAborted =>
            {
                break
            }
            Err(e) => return Err(format!("读响应体失败: {}", e)),
        }
    }
    Ok(())
}

fn attest(fd: i32, lock: &Mutex<()>, spki: &[u8], nonce: &[u8]) -> Result<Vec<u8>, String> {
    let _g = lock.lock().unwrap_or_else(|p| p.into_inner());
    match nsm_process_request(
        fd,
        Request::Attestation {
            user_data: None,
            nonce: Some(ByteBuf::from(nonce.to_vec())),
            public_key: Some(ByteBuf::from(spki.to_vec())),
        },
    ) {
        Response::Attestation { document } => Ok(document),
        other => Err(format!("nsm: {:?}", other)),
    }
}

#[allow(clippy::too_many_arguments)]
fn write_attested_trailer(
    s: &mut VsockStream,
    sk: &SigningKey,
    spki: &[u8],
    nsm_fd: i32,
    nsm_lock: &Mutex<()>,
    m: &Metrics,
    head: &ReqHead,
    nonce_bytes: &[u8],
    norm_method: &str,
    status: u16,
    content_type: &str,
    req_body_hex: &str,
    resp_body_hex: &str,
    extracted: Option<&Extracted>,
) -> Result<(), String> {
    if !no_crlf(content_type) {
        return Err("上游 content-type 含非法 CR/LF".into());
    }
    let norm_host = head.upstream.host.to_lowercase();
    let norm_path = path_no_query(&head.upstream.path).to_string();
    let fields = StatementFields {
        nonce_b64: &head.nonce,
        upstream_host: &norm_host,
        upstream_path: &norm_path,
        http_method: norm_method,
        http_status: status,
        resp_content_type: content_type,
        request_body_sha256_hex: req_body_hex,
        response_body_sha256_hex: resp_body_hex,
    };
    let statement = match extracted {
        Some(x) => build_v3_statement(&fields, x),
        None => statement_base(DOMAIN_V2, &fields).into_bytes(),
    };
    let sig = sk.sign(&statement).to_bytes();
    let t_nsm = Instant::now();
    let doc = attest(nsm_fd, nsm_lock, spki, nonce_bytes)?;
    m.nsm_ns_total
        .fetch_add(t_nsm.elapsed().as_nanos() as u64, Ordering::Relaxed);
    m.nsm_calls.fetch_add(1, Ordering::Relaxed);
    let mut trailer = json!({
        "v": if extracted.is_some() { 3 } else { 2 },
        "alg": "ed25519",
        "public_key": B64.encode(spki),
        "nonce": head.nonce,
        "upstream_host": norm_host,
        "upstream_path": norm_path,
        "http_method": norm_method,
        "http_status": status,
        "resp_content_type": content_type,
        "request_body_sha256": req_body_hex,
        "response_body_sha256": resp_body_hex,
        "signature": B64.encode(sig),
        "attestation": B64.encode(&doc),
    });
    if let Some(x) = extracted {
        trailer["model_rule"] = json!(x.model_rule);
        trailer["response_model"] = json!(x.response_model);
        trailer["text_rule"] = json!(x.text_rule);
        trailer["response_text_sha256"] = json!(x.response_text_sha256);
    }
    write_frame(s, RESP_TRAILER, trailer.to_string().as_bytes())
        .map_err(|e| format!("写 RESP_TRAILER: {e}"))
}

fn handle(
    s: &mut VsockStream,
    sk: &SigningKey,
    spki: &[u8],
    nsm_fd: i32,
    nsm_lock: &Mutex<()>,
    m: &Metrics,
) -> Result<(), String> {
    let (t1, head_buf) = read_frame(s, MAX_REQ_HEAD).map_err(|e| format!("读 HEAD 帧: {}", e))?;
    if t1 != REQ_HEAD {
        return Err(format!("期望 REQ_HEAD，收到 {:#x}", t1));
    }
    let head: ReqHead =
        serde_json::from_slice(&head_buf).map_err(|e| format!("HEAD JSON: {}", e))?;
    drop(head_buf);
    let (t2, body) = read_frame(s, MAX_REQ_FRAME).map_err(|e| format!("读 BODY 帧: {}", e))?;
    if t2 != REQ_BODY {
        return Err(format!("期望 REQ_BODY，收到 {:#x}", t2));
    }
    let req_body_hex = {
        let mut hh = Sha256::new();
        hh.update(&body);
        hex(&hh.finalize())
    };
    let nonce_bytes = B64
        .decode(head.nonce.as_bytes())
        .map_err(|e| format!("nonce base64: {}", e))?;

    if !no_crlf(&head.upstream.host)
        || !no_crlf(&head.upstream.method)
        || !no_crlf(&head.upstream.path)
    {
        return Err("upstream host/method/path 含非法 CR/LF".into());
    }
    for (k, v) in &head.upstream.headers {
        if !no_crlf(k) || !no_crlf(v) {
            return Err("请求头含非法 CR/LF".into());
        }
    }
    if let Some(tok) = &head.token {
        if !no_crlf(tok) {
            return Err("token 含非法 CR/LF".into());
        }
    }

    let profile = decode_profile(&head);
    let seed = head.tls_seed.as_deref().and_then(|s| B64.decode(s).ok());
    let sock = VsockStream::connect(&VsockAddr::new(PARENT_CID, head.egress_port))
        .map_err(|e| format!("连 vsock-proxy 失败: {}", e))?;
    sock.set_read_timeout(Some(UPSTREAM_IO_TIMEOUT)).ok();
    sock.set_write_timeout(Some(UPSTREAM_IO_TIMEOUT)).ok();
    let norm_method = head.upstream.method.to_uppercase();
    if profile.as_ref().map(|p| p.stack) == Some(tls_profile::Stack::RustlsAwsLc) {
        let profile = profile.as_ref().unwrap();
        let mut tls = egress_rustls_aws_lc::connect(profile, sock, &head.upstream.host)
            .map_err(|e| format!("rustls/aws-lc 出口: {e}"))?;
        while tls.conn.is_handshaking() {
            tls.conn
                .complete_io(&mut tls.sock)
                .map_err(|e| format!("rustls/aws-lc handshake: {e}"))?;
        }
        if tls.conn.alpn_protocol() != Some(b"h2") {
            return Err(format!(
                "Grok upstream did not negotiate h2: {:?}",
                tls.conn.alpn_protocol()
            ));
        }
        tls.sock
            .set_read_timeout(Some(Duration::from_millis(250)))
            .ok();
        let h2 = profile
            .h2
            .as_ref()
            .ok_or_else(|| "Grok profile missing h2 fingerprint".to_string())?;
        let ordered = parse_headers_ordered(&head.upstream.headers_ordered).unwrap_or_else(|| {
            head.upstream
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        });
        let (response, resp_body_hex, extracted, content_type) = {
            let mut sink = AttestedH2Sink {
                control: s,
                head: &head,
                body: None,
                content_type: String::new(),
            };
            let response = h2_client::execute(
                tls,
                h2,
                &head.upstream.host,
                &norm_method,
                &head.upstream.path,
                &ordered,
                head.token.as_deref(),
                &body,
                MAX_RESP,
                &mut sink,
            )?;
            let body_state = sink
                .body
                .take()
                .unwrap_or_else(|| ResponseBody::new(&head, None, &sink.content_type));
            let control = &mut *sink.control;
            let (resp_body_hex, extracted) = body_state.finish(&mut |bytes| {
                write_frame(control, RESP_CHUNK, bytes)
                    .map_err(|e| format!("写 h2 RESP_CHUNK: {e}"))
            })?;
            (response, resp_body_hex, extracted, sink.content_type)
        };
        m.resp_bytes_total
            .fetch_add(response.body_bytes as u64, Ordering::Relaxed);
        write_attested_trailer(
            s,
            sk,
            spki,
            nsm_fd,
            nsm_lock,
            m,
            &head,
            &nonce_bytes,
            &norm_method,
            response.status,
            &content_type,
            &req_body_hex,
            &resp_body_hex,
            extracted.as_ref(),
        )?;
        return Ok(());
    }
    let mut tls: Box<dyn ReadWrite> = match profile.as_ref().map(|p| p.stack) {
        Some(tls_profile::Stack::Boring) => Box::new(
            egress_boring::connect(
                profile.as_ref().unwrap(),
                sock,
                &head.upstream.host,
                seed.as_deref(),
            )
            .map_err(|e| format!("btls 出口: {}", e))?,
        ),
        Some(tls_profile::Stack::OpenSsl) => Box::new(
            egress_openssl::connect(
                profile.as_ref().unwrap(),
                sock,
                &head.upstream.host,
                seed.as_deref(),
            )
            .map_err(|e| format!("openssl 出口: {}", e))?,
        ),
        Some(tls_profile::Stack::RustlsAwsLc) => unreachable!("handled by h2 branch"),
        _ => {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            // 两个 provider 同时编入后必须显式选 ring；保持历史无画像兜底逐字节不变。
            let config = ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("rustls/ring versions: {}", e))?
            .with_root_certificates(roots)
            .with_no_client_auth();
            let server_name = ServerName::try_from(head.upstream.host.clone())
                .map_err(|e| format!("SNI 非法: {:?}", e))?;
            let conn = ClientConnection::new(Arc::new(config), server_name)
                .map_err(|e| format!("TLS 初始化失败: {}", e))?;
            Box::new(rustls::StreamOwned::new(conn, sock))
        }
    };

    // When an ordered header template is supplied, emit headers verbatim (exact
    // order/case). Otherwise fall back to the map path (sorted + lowercased +
    // connection: close), byte-identical to before.
    let req = match parse_headers_ordered(&head.upstream.headers_ordered) {
        Some(ordered) => build_request_head_ordered(
            &norm_method,
            &head.upstream.path,
            &head.upstream.host,
            &ordered,
            head.token.as_deref(),
            body.len(),
        ),
        None => build_request_head_unordered(
            &norm_method,
            &head.upstream.path,
            &head.upstream.host,
            &head.upstream.headers,
            head.token.as_deref(),
            body.len(),
        ),
    };

    tls.write_all(req.as_bytes())
        .map_err(|e| format!("TLS 写请求头失败: {}", e))?;
    tls.write_all(&body)
        .map_err(|e| format!("TLS 写请求体失败: {}", e))?;
    tls.flush().ok();

    // The complete request has already crossed the TLS stream. If the peer now
    // closes before a valid HTTP status line, its execution outcome is unknown:
    // surface a structured fail-closed error so the relay cannot replay it via
    // the non-attested renderer.
    let (head_bytes, leftover) =
        read_until_headers(&mut *tls).map_err(upstream_response_status_missing)?;
    let h = parse_headers(&head_bytes).map_err(upstream_response_status_missing)?;

    let content_type = h.content_type.clone().unwrap_or_default();
    let coding = response_coding(
        &head,
        h.headers.get("content-encoding").map(String::as_str),
    )?;
    let forwarded: BTreeMap<&String, &String> = h
        .headers
        .iter()
        .filter(|(name, _)| forwarded_header(name, coding.is_some()))
        .collect();
    write_frame(
        s,
        RESP_HEAD,
        json!({ "status": h.status, "headers": forwarded })
            .to_string()
            .as_bytes(),
    )
    .map_err(|e| format!("写 RESP_HEAD: {}", e))?;

    let mut response_body = ResponseBody::new(&head, coding, &content_type);
    let mut streamed = 0usize;
    let (resp_body_hex, extracted) = {
        let mut emit = |bytes: &[u8]| -> Result<(), String> {
            write_frame(s, RESP_CHUNK, bytes).map_err(|e| format!("写 RESP_CHUNK: {}", e))
        };
        {
            let mut sink = |bytes: &[u8]| -> Result<(), String> {
                streamed += bytes.len();
                response_body.feed(bytes, &mut emit)
            };
            if h.chunked {
                stream_chunked(leftover, &mut *tls, &mut sink)?;
            } else {
                stream_plain(leftover, &mut *tls, h.content_length, &mut sink)?;
            }
        }
        response_body.finish(&mut emit)?
    };
    m.resp_bytes_total
        .fetch_add(streamed as u64, Ordering::Relaxed);

    write_attested_trailer(
        s,
        sk,
        spki,
        nsm_fd,
        nsm_lock,
        m,
        &head,
        &nonce_bytes,
        &norm_method,
        h.status,
        &content_type,
        &req_body_hex,
        &resp_body_hex,
        extracted.as_ref(),
    )
}

#[derive(Default)]
struct Metrics {
    accepted: AtomicU64,
    shed: AtomicU64,
    completed: AtomicU64,
    failed: AtomicU64,
    panicked: AtomicU64,
    in_flight: AtomicUsize,
    in_flight_max: AtomicUsize,
    queue_depth: AtomicUsize,
    queue_depth_max: AtomicUsize,
    handle_ns_total: AtomicU64,
    nsm_ns_total: AtomicU64,
    nsm_calls: AtomicU64,
    resp_bytes_total: AtomicU64,
}

impl Metrics {
    fn snapshot(&self) -> String {
        let r = Ordering::Relaxed;
        let done = self.completed.load(r) + self.failed.load(r) + self.panicked.load(r);
        let round2 = |x: f64| (x * 100.0).round() / 100.0;
        let avg_handle_ms = if done > 0 {
            round2(self.handle_ns_total.load(r) as f64 / done as f64 / 1.0e6)
        } else {
            0.0
        };
        let nc = self.nsm_calls.load(r);
        let avg_nsm_ms = if nc > 0 {
            round2(self.nsm_ns_total.load(r) as f64 / nc as f64 / 1.0e6)
        } else {
            0.0
        };
        json!({
            "n_workers": N_WORKERS,
            "queue_cap": QUEUE_CAP,
            "accepted": self.accepted.load(r),
            "shed": self.shed.load(r),
            "completed": self.completed.load(r),
            "failed": self.failed.load(r),
            "panicked": self.panicked.load(r),
            "in_flight": self.in_flight.load(r),
            "in_flight_max": self.in_flight_max.load(r),
            "queue_depth": self.queue_depth.load(r),
            "queue_depth_max": self.queue_depth_max.load(r),
            "avg_handle_ms": avg_handle_ms,
            "avg_nsm_ms": avg_nsm_ms,
            "nsm_calls": nc,
            "resp_bytes_total": self.resp_bytes_total.load(r),
        })
        .to_string()
    }
}

fn bump_max(cur: usize, max: &AtomicUsize) {
    let mut m = max.load(Ordering::Relaxed);
    while cur > m {
        match max.compare_exchange_weak(m, cur, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(x) => m = x,
        }
    }
}

struct Ctx {
    sk: Arc<SigningKey>,
    spki: Arc<Vec<u8>>,
    nsm_fd: i32,
    nsm_lock: Mutex<()>,
    m: Metrics,
}

fn worker(rx: Arc<Mutex<Receiver<VsockStream>>>, ctx: Arc<Ctx>) {
    loop {
        let job = { rx.lock().unwrap().recv() };
        let mut s = match job {
            Ok(s) => s,
            Err(_) => return,
        };
        ctx.m.queue_depth.fetch_sub(1, Ordering::Relaxed);
        let now = ctx.m.in_flight.fetch_add(1, Ordering::Relaxed) + 1;
        bump_max(now, &ctx.m.in_flight_max);
        let start = Instant::now();

        s.set_read_timeout(Some(CONTROL_IO_TIMEOUT)).ok();
        s.set_write_timeout(Some(CONTROL_IO_TIMEOUT)).ok();
        let res = catch_unwind(AssertUnwindSafe(|| {
            handle(
                &mut s,
                &ctx.sk,
                &ctx.spki,
                ctx.nsm_fd,
                &ctx.nsm_lock,
                &ctx.m,
            )
        }));

        ctx.m
            .handle_ns_total
            .fetch_add(start.elapsed().as_nanos() as u64, Ordering::Relaxed);
        ctx.m.in_flight.fetch_sub(1, Ordering::Relaxed);
        match res {
            Ok(Ok(())) => {
                ctx.m.completed.fetch_add(1, Ordering::Relaxed);
            }
            Ok(Err(e)) => {
                ctx.m.failed.fetch_add(1, Ordering::Relaxed);
                eprintln!("handle error: {}", e);
                let _ = write_frame(&mut s, ERR, error_frame_payload(&e).to_string().as_bytes());
            }
            Err(_) => {
                ctx.m.panicked.fetch_add(1, Ordering::Relaxed);
                eprintln!("handle panicked (caught)");
            }
        }
    }
}

fn serve_metrics(ctx: Arc<Ctx>) {
    let l = match VsockListener::bind(&VsockAddr::new(VMADDR_CID_ANY, METRICS_PORT)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("metrics bind 失败: {}", e);
            return;
        }
    };
    for stream in l.incoming() {
        if let Ok(mut s) = stream {
            s.set_write_timeout(Some(ADMIN_TIMEOUT)).ok();
            let _ = write_frame(&mut s, STATS, ctx.m.snapshot().as_bytes());
        }
    }
}

fn main() {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).unwrap();
    let sk = Arc::new(SigningKey::from_bytes(&seed));
    let vk = sk.verifying_key().to_bytes();
    let mut spki_v = vec![
        0x30u8, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    spki_v.extend_from_slice(&vk);
    let spki = Arc::new(spki_v);

    let nsm_fd = nsm_init();
    let ctx = Arc::new(Ctx {
        sk,
        spki,
        nsm_fd,
        nsm_lock: Mutex::new(()),
        m: Metrics::default(),
    });

    let (tx, rx) = sync_channel::<VsockStream>(QUEUE_CAP);
    let rx = Arc::new(Mutex::new(rx));
    let mut spawned = 0usize;
    for i in 0..N_WORKERS {
        let rx = Arc::clone(&rx);
        let ctx = Arc::clone(&ctx);
        match thread::Builder::new()
            .name(format!("worker-{}", i))
            .spawn(move || worker(rx, ctx))
        {
            Ok(_) => spawned += 1,
            Err(e) => eprintln!("起 worker {} 失败（非致命）: {}", i, e),
        }
    }

    {
        let ctx = Arc::clone(&ctx);
        if let Err(e) = thread::Builder::new()
            .name("metrics".into())
            .spawn(move || serve_metrics(ctx))
        {
            eprintln!("起 metrics 线程失败（非致命）: {}", e);
        }
    }

    let listener = VsockListener::bind(&VsockAddr::new(VMADDR_CID_ANY, PORT)).expect("bind vsock");
    eprintln!(
        "listening on vsock :{} (workers={}/{}, queue={}), metrics :{}",
        PORT, spawned, N_WORKERS, QUEUE_CAP, METRICS_PORT
    );

    for stream in listener.incoming() {
        let s = match stream {
            Ok(s) => s,
            Err(_) => continue,
        };
        let q = ctx.m.queue_depth.fetch_add(1, Ordering::Relaxed) + 1;
        bump_max(q, &ctx.m.queue_depth_max);
        match tx.try_send(s) {
            Ok(()) => {
                ctx.m.accepted.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Full(mut s)) => {
                ctx.m.queue_depth.fetch_sub(1, Ordering::Relaxed);
                ctx.m.shed.fetch_add(1, Ordering::Relaxed);
                s.set_write_timeout(Some(ADMIN_TIMEOUT)).ok();
                let _ = write_frame(
                    &mut s,
                    ERR,
                    json!({ "code": "busy", "message": "enclave at capacity, retry" })
                        .to_string()
                        .as_bytes(),
                );
            }
            Err(TrySendError::Disconnected(_)) => {
                ctx.m.queue_depth.fetch_sub(1, Ordering::Relaxed);
                break;
            }
        }
    }
}

#[cfg(test)]
mod response_stream_tests {
    use super::stream_plain;
    use std::io::{Cursor, Error, ErrorKind, Read, Result as IoResult};

    #[test]
    fn content_length_short_read_is_rejected() {
        let mut reader = Cursor::new(Vec::<u8>::new());
        let mut out = Vec::new();
        let err = stream_plain(b"abc".to_vec(), &mut reader, Some(5), |bytes| {
            out.extend_from_slice(bytes);
            Ok(())
        })
        .expect_err("short content-length body must fail");

        assert!(err.contains("content-length 响应提前 EOF"));
        assert_eq!(out, b"abc");
    }

    #[test]
    fn content_length_unexpected_eof_is_rejected() {
        struct OneThenUnexpectedEof {
            sent: bool,
        }

        impl Read for OneThenUnexpectedEof {
            fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
                if !self.sent {
                    self.sent = true;
                    buf[0] = b'a';
                    return Ok(1);
                }
                Err(Error::new(ErrorKind::UnexpectedEof, "truncated"))
            }
        }

        let mut reader = OneThenUnexpectedEof { sent: false };
        let mut out = Vec::new();
        let err = stream_plain(Vec::new(), &mut reader, Some(2), |bytes| {
            out.extend_from_slice(bytes);
            Ok(())
        })
        .expect_err("unexpected EOF before content-length must fail");

        assert!(err.contains("content-length 响应提前 EOF"));
        assert_eq!(out, b"a");
    }

    #[test]
    fn content_length_only_forwards_declared_initial_bytes() {
        let mut reader = Cursor::new(Vec::<u8>::new());
        let mut out = Vec::new();
        stream_plain(b"abcdef".to_vec(), &mut reader, Some(3), |bytes| {
            out.extend_from_slice(bytes);
            Ok(())
        })
        .expect("declared content-length bytes are complete");

        assert_eq!(out, b"abc");
    }

    #[test]
    fn close_delimited_response_still_reads_to_eof() {
        let mut reader = Cursor::new(b"def".to_vec());
        let mut out = Vec::new();
        stream_plain(b"abc".to_vec(), &mut reader, None, |bytes| {
            out.extend_from_slice(bytes);
            Ok(())
        })
        .expect("close-delimited body can end at EOF");

        assert_eq!(out, b"abcdef");
    }
}

// Ordered outgoing headers: emitted verbatim in the given order and case.
#[cfg(test)]
mod ordered_headers {
    use super::{build_request_head_ordered, build_request_head_unordered, parse_headers_ordered};
    use std::collections::BTreeMap;

    fn s(x: &str) -> String {
        x.to_string()
    }

    #[test]
    fn ordered_emit_preserves_order_case_and_fills_sentinels() {
        let ordered = vec![
            (s("Accept"), s("application/json")),
            (s("Authorization"), s("")), // empty sentinel -> filled from token
            (s("User-Agent"), s("example-client/1.0")),
            (s("Connection"), s("keep-alive")),
            (s("Host"), s("api.example.com")),
            (s("Content-Length"), s("")), // empty sentinel -> filled with body_len
        ];
        let text = build_request_head_ordered(
            "POST",
            "/v1/messages?beta=true",
            "fallback",
            &ordered,
            Some("tok123"),
            2,
        );
        let head = text.split("\r\n\r\n").next().unwrap();
        let lines: Vec<&str> = head.split("\r\n").collect();
        assert_eq!(lines[0], "POST /v1/messages?beta=true HTTP/1.1");
        assert_eq!(
            lines[1..].to_vec(),
            vec![
                "Accept: application/json",
                "Authorization: Bearer tok123",
                "User-Agent: example-client/1.0",
                "Connection: keep-alive", // not connection: close
                "Host: api.example.com",
                "Content-Length: 2",
            ]
        );
        assert!(text.ends_with("\r\n\r\n")); // head only; body written by caller
        assert_eq!(text.matches("Content-Length").count(), 1);
    }

    #[test]
    fn ordered_emit_strips_te_and_backfills_missing_host_and_clen() {
        let ordered = vec![
            (s("Accept"), s("application/json")),
            (s("transfer-encoding"), s("chunked")), // stripped
        ];
        let text = build_request_head_ordered("POST", "/x", "host.example", &ordered, None, 3);
        assert!(!text.to_lowercase().contains("transfer-encoding"));
        assert!(text.contains("host: host.example\r\n")); // backfilled
        assert!(text.contains("content-length: 3\r\n")); // backfilled
        assert!(!text.to_lowercase().contains("authorization")); // no token -> omitted
    }

    #[test]
    fn ordered_emit_preserves_raw_authorization_without_token() {
        let text = build_request_head_ordered(
            "GET",
            "/api/monitor/usage/quota/limit",
            "open.bigmodel.cn",
            &[(s("Authorization"), s("bare-zhipu-key"))],
            None,
            0,
        );
        assert!(text.contains("Authorization: bare-zhipu-key\r\n"));
        assert!(!text.contains("Bearer bare-zhipu-key"));
    }

    #[test]
    fn unordered_emit_preserves_raw_authorization_without_token() {
        let headers = BTreeMap::from([(s("authorization"), s("bare-zhipu-key"))]);
        let text = build_request_head_unordered(
            "GET",
            "/api/monitor/usage/quota/limit",
            "open.bigmodel.cn",
            &headers,
            None,
            0,
        );
        assert!(text.contains("authorization: bare-zhipu-key\r\n"));
        assert!(!text.contains("Bearer bare-zhipu-key"));
    }

    #[test]
    fn token_overrides_raw_authorization() {
        let text = build_request_head_ordered(
            "GET",
            "/x",
            "host.example",
            &[(s("Authorization"), s("must-not-leak"))],
            Some("oauth-token"),
            0,
        );
        assert!(text.contains("Authorization: Bearer oauth-token\r\n"));
        assert!(!text.contains("must-not-leak"));
    }

    #[test]
    fn parse_headers_ordered_preserves_order() {
        let v = Some(vec![
            vec![s("B-Header"), s("1")],
            vec![s("a-header"), s("2")],
        ]);
        assert_eq!(
            parse_headers_ordered(&v).unwrap(),
            vec![(s("B-Header"), s("1")), (s("a-header"), s("2"))]
        );
    }

    #[test]
    fn parse_headers_ordered_rejects_malformed_and_missing() {
        assert!(parse_headers_ordered(&None).is_none());
        assert!(parse_headers_ordered(&Some(vec![vec![s("only-one")]])).is_none());
        assert!(parse_headers_ordered(&Some(vec![vec![s("a"), s("b"), s("c")]])).is_none());
    }
}

#[cfg(test)]
mod error_classification_tests {
    use super::{
        error_frame_payload, upstream_response_status_missing,
        UPSTREAM_RESPONSE_STATUS_MISSING_CODE,
    };

    #[test]
    fn emits_structured_status_missing_error_after_request_write() {
        let encoded = upstream_response_status_missing("读响应头时连接关闭");
        assert_eq!(
            error_frame_payload(&encoded),
            serde_json::json!({
                "code": UPSTREAM_RESPONSE_STATUS_MISSING_CODE,
                "message": "读响应头时连接关闭",
            })
        );
    }

    #[test]
    fn keeps_pre_request_enclave_failures_degradable() {
        assert_eq!(
            error_frame_payload("TLS 初始化失败"),
            serde_json::json!({
                "code": "enclave",
                "message": "TLS 初始化失败",
            })
        );
    }
}
