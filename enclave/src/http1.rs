// SPDX-License-Identifier: MIT OR Apache-2.0
//
// HTTP/1.1 request and response heads, as they go over the upstream TLS connection.

use std::collections::BTreeMap;
use std::io::{ErrorKind, Read};

const MAX_HEAD: usize = 64 * 1024;

pub fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    (0..=hay.len() - needle.len()).find(|&i| &hay[i..i + needle.len()] == needle)
}

pub fn no_crlf(s: &str) -> bool {
    !s.bytes().any(|b| b == b'\r' || b == b'\n')
}

/// Whether an ordered template can only make the head it is meant to: a line break in it could end
/// the head early and put another body in front of the one the statement hashes.
pub fn valid_headers_ordered(v: &Option<Vec<Vec<String>>>) -> bool {
    let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    v.iter().flatten().all(|pair| {
        pair.first().is_some_and(|name| !name.is_empty() && name.bytes().all(token))
            && pair.iter().all(|part| no_crlf(part))
    })
}

/// Validate the caller-provided ordered header template: each item must be exactly
/// [name, value]; any malformed item yields None (caller falls back to the map path).
pub fn parse_headers_ordered(v: &Option<Vec<Vec<String>>>) -> Option<Vec<(String, String)>> {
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
/// `content-length` slot is filled with the actual body length and the `host` slot with `host`.
/// `transfer-encoding` is stripped. Without a body (`None`: a WebSocket handshake) there is no
/// `content-length` either. Safety net: if the template omits host / content-length they are
/// appended so the request stays well-formed. `connection` is NOT hard-coded here — it is carried
/// by the template when provided.
pub fn build_request_head_ordered(
    norm_method: &str,
    path: &str,
    host: &str,
    ordered: &[(String, String)],
    token: Option<&str>,
    body_len: Option<usize>,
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
            if let Some(n) = body_len {
                s.push_str(&format!("{}: {}\r\n", k, n));
            }
            clen_seen = true;
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            // strip: a fixed-length body must not carry TE (matches the map path)
        } else {
            // The host whose certificate was checked and which is signed: a server that holds many
            // would answer for whichever one the template named.
            let is_host = k.eq_ignore_ascii_case("host");
            host_seen |= is_host;
            s.push_str(&format!("{}: {}\r\n", k, if is_host { host } else { v }));
        }
    }
    if !host_seen {
        s.push_str(&format!("host: {}\r\n", host));
    }
    if let Some(n) = body_len.filter(|_| !clen_seen) {
        s.push_str(&format!("content-length: {}\r\n", n));
    }
    s.push_str("\r\n");
    s
}

/// Assemble the legacy map-path HTTP/1.1 head. Header iteration order remains
/// the BTreeMap order supplied by the caller. Bearer token injection wins over
/// any raw authorization value; without a token, a non-empty raw value is kept.
pub fn build_request_head_unordered(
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

pub struct Headers {
    pub status: u16,
    pub content_type: Option<String>,
    pub chunked: bool,
    pub content_length: Option<usize>,
    pub headers: BTreeMap<String, String>,
}

pub fn parse_headers(head: &[u8]) -> Result<Headers, String> {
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

pub fn read_until_headers<R: Read + ?Sized>(tls: &mut R) -> Result<(Vec<u8>, Vec<u8>), String> {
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

#[cfg(test)]
mod tests {
    use super::{
        build_request_head_ordered, build_request_head_unordered, parse_headers_ordered,
        valid_headers_ordered,
    };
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
            (s("Host"), s("other.example")), // -> the host whose certificate was checked
            (s("Content-Length"), s("")), // empty sentinel -> filled with body_len
        ];
        let text = build_request_head_ordered(
            "POST",
            "/v1/messages?beta=true",
            "api.example.com",
            &ordered,
            Some("tok123"),
            Some(2),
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
        let text = build_request_head_ordered("POST", "/x", "host.example", &ordered, None, Some(3));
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
            Some(0),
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
            Some(0),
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

    #[test]
    fn a_handshake_has_no_content_length() {
        let ordered = vec![(s("Host"), s("api.example.com")), (s("Upgrade"), s("websocket"))];
        assert_eq!(
            build_request_head_ordered("GET", "/v1/ws", "api.example.com", &ordered, None, None),
            "GET /v1/ws HTTP/1.1\r\nHost: api.example.com\r\nUpgrade: websocket\r\n\r\n"
        );
    }

    #[test]
    fn an_ordered_header_cannot_end_the_head() {
        let with = |name: &str, value: &str| Some(vec![vec![s("Host"), s("a")], vec![s(name), s(value)]]);
        assert!(valid_headers_ordered(&None));
        assert!(valid_headers_ordered(&with("X-Note", "caf\u{e9}, \"b: c\"")));
        for (name, value) in [
            ("X", "a\r\ncontent-length: 1\r\n\r\nb"),
            ("X", "a\nb"),
            ("X\r\nY", "a"),
            ("content-length ", "1"),
            ("X: y", "a"),
            ("", "a"),
        ] {
            assert!(!valid_headers_ordered(&with(name, value)), "{name:?} {value:?}");
        }
    }
}
