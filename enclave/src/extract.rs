// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Rule-driven extraction from an SSE response body (v3 statements).
//
// The parent passes one rule for the model and one for the answer text with each request; the
// enclave knows no vendor format. It applies the rules to the decoded body it observed and signs
// the rule text next to each result, so a verifier can check that the rule is the one it accepts
// for the signed host and path.
//
// Rule grammar (every byte %x21-7E, at most 256 bytes):
//     rule      = *condition pointer
//     condition = "[" pointer "=" literal "]"
//     pointer   = 1*( "/" token )            ; RFC 6901 JSON Pointer, no "[", "]" or "="
//     literal   = 1*( %x21-7E except "[" and "]" )
// A rule matches an event whose JSON payload has a string equal to `literal` at every
// condition pointer; the matched value is the string at `pointer`.
//
// Body processing (the verifier repeats exactly this):
//   - Only a `text/event-stream` body is read. Lines end at LF; one CR before the LF is removed.
//     `data` lines of one event are joined with LF; a blank line ends the event; an event still
//     open when the body ends is dropped (WHATWG server-sent events).
//   - A payload whose first byte is not `{` is skipped. A payload starting with `{` must parse with
//     serde_json (which also rejects unpaired surrogate escapes, numbers that overflow an f64 and
//     more than 127 nested levels), and an event may not exceed 1 MiB; otherwise extraction fails
//     and both results are empty.
//   - Model: the first matched string. It must be 1-128 bytes of %x21-7E, otherwise it is empty.
//   - Text: SHA-256 over the UTF-8 concatenation of every matched string (zero matches hash the
//     empty string).

use serde_json::Value;
use sha2::{Digest, Sha256};

pub const MAX_RULE_LEN: usize = 256;
pub const MAX_EVENT_BYTES: usize = 1024 * 1024;
pub const MAX_MODEL_LEN: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    raw: String,
    conditions: Vec<(String, String)>,
    target: String,
}

impl Rule {
    pub fn raw(&self) -> &str {
        &self.raw
    }

    fn select<'a>(&self, event: &'a Value) -> Option<&'a str> {
        for (pointer, literal) in &self.conditions {
            match event.pointer(pointer) {
                Some(Value::String(s)) if s == literal => {}
                _ => return None,
            }
        }
        match event.pointer(&self.target) {
            Some(Value::String(s)) => Some(s.as_str()),
            _ => None,
        }
    }
}

fn valid_pointer(p: &str) -> bool {
    if !p.starts_with('/') || p.bytes().any(|b| matches!(b, b'[' | b']' | b'=')) {
        return false;
    }
    let bytes = p.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'~' && !matches!(bytes.get(i + 1), Some(b'0') | Some(b'1')) {
            return false;
        }
    }
    true
}

/// Parses a rule; `None` if it does not follow the grammar.
pub fn parse_rule(raw: &str) -> Option<Rule> {
    if raw.is_empty() || raw.len() > MAX_RULE_LEN || !raw.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return None;
    }
    let mut conditions = Vec::new();
    let mut rest = raw;
    while let Some(after) = rest.strip_prefix('[') {
        let end = after.find(']')?;
        let inner = &after[..end];
        let eq = inner.find('=')?;
        let (pointer, literal) = (&inner[..eq], &inner[eq + 1..]);
        if !valid_pointer(pointer) || literal.is_empty() || literal.contains('[') {
            return None;
        }
        conditions.push((pointer.to_string(), literal.to_string()));
        rest = &after[end + 1..];
    }
    if !valid_pointer(rest) {
        return None;
    }
    Some(Rule {
        raw: raw.to_string(),
        conditions,
        target: rest.to_string(),
    })
}

fn valid_model(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_MODEL_LEN && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

pub fn is_event_stream(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case("text/event-stream")
}

/// The four v3 statement values.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Extracted {
    pub model_rule: String,
    pub response_model: String,
    pub text_rule: String,
    pub response_text_sha256: String,
}

pub struct Extractor {
    model_rule: Option<Rule>,
    text_rule: Option<Rule>,
    active: bool,
    failed: bool,
    line: Vec<u8>,
    data: Vec<u8>,
    has_data: bool,
    model: Option<String>,
    model_decided: bool,
    text: Sha256,
}

impl Extractor {
    pub fn new(model_rule: Option<&str>, text_rule: Option<&str>, content_type: &str) -> Extractor {
        let model_rule = model_rule.and_then(parse_rule);
        let text_rule = text_rule.and_then(parse_rule);
        let active = (model_rule.is_some() || text_rule.is_some()) && is_event_stream(content_type);
        Extractor {
            model_rule,
            text_rule,
            active,
            failed: false,
            line: Vec::new(),
            data: Vec::new(),
            has_data: false,
            model: None,
            model_decided: false,
            text: Sha256::new(),
        }
    }

    pub fn push(&mut self, mut bytes: &[u8]) {
        if !self.active || self.failed {
            return;
        }
        while let Some(pos) = bytes.iter().position(|&b| b == b'\n') {
            if self.line.len() + pos > MAX_EVENT_BYTES {
                self.failed = true;
                return;
            }
            self.line.extend_from_slice(&bytes[..pos]);
            bytes = &bytes[pos + 1..];
            let mut line = std::mem::take(&mut self.line);
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            self.line_done(&line);
            if self.failed {
                return;
            }
        }
        if self.line.len() + bytes.len() > MAX_EVENT_BYTES {
            self.failed = true;
            return;
        }
        self.line.extend_from_slice(bytes);
    }

    fn line_done(&mut self, line: &[u8]) {
        if line.is_empty() {
            if self.has_data {
                let data = std::mem::take(&mut self.data);
                self.has_data = false;
                self.event(&data);
            }
            return;
        }
        if line[0] == b':' {
            return;
        }
        let (field, value) = match line.iter().position(|&b| b == b':') {
            Some(i) => {
                let v = &line[i + 1..];
                (&line[..i], v.strip_prefix(b" ").unwrap_or(v))
            }
            None => (line, &line[line.len()..]),
        };
        if field != b"data" {
            return;
        }
        if self.has_data {
            self.data.push(b'\n');
        }
        self.data.extend_from_slice(value);
        self.has_data = true;
        if self.data.len() > MAX_EVENT_BYTES {
            self.failed = true;
        }
    }

    fn event(&mut self, payload: &[u8]) {
        if payload.first() != Some(&b'{') {
            return;
        }
        let event: Value = match serde_json::from_slice(payload) {
            Ok(v) => v,
            Err(_) => {
                self.failed = true;
                return;
            }
        };
        if !self.model_decided {
            if let Some(rule) = &self.model_rule {
                if let Some(s) = rule.select(&event) {
                    self.model = valid_model(s).then(|| s.to_string());
                    self.model_decided = true;
                }
            }
        }
        if let Some(rule) = &self.text_rule {
            if let Some(s) = rule.select(&event) {
                self.text.update(s.as_bytes());
            }
        }
    }

    pub fn finish(self) -> Extracted {
        let ok = self.active && !self.failed;
        Extracted {
            model_rule: self.model_rule.as_ref().map(|r| r.raw.clone()).unwrap_or_default(),
            response_model: if ok { self.model.unwrap_or_default() } else { String::new() },
            text_rule: self.text_rule.as_ref().map(|r| r.raw.clone()).unwrap_or_default(),
            response_text_sha256: if ok && self.text_rule.is_some() {
                hex(&self.text.finalize())
            } else {
                String::new()
            },
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODEL: &str = "[/type=message_start]/message/model";
    const TEXT: &str = "[/type=content_block_delta][/delta/type=text_delta]/delta/text";

    const STREAM: &str = "event: message_start\r\n\
data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_01\",\"model\":\"claude-opus-5-6\"}}\r\n\r\n\
: keepalive\n\n\
event: content_block_delta\n\
data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hel\"}}\n\n\
event: content_block_delta\n\
data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{}\"}}\n\n\
event: content_block_delta\n\
data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"lo \\u4f60\\u597d\"}}\n\n\
data: [DONE]\n\n";

    fn run(body: &[u8], piece: usize, ct: &str) -> Extracted {
        let mut x = Extractor::new(Some(MODEL), Some(TEXT), ct);
        for c in body.chunks(piece.max(1)) {
            x.push(c);
        }
        x.finish()
    }

    fn sha_hex(s: &str) -> String {
        hex(&Sha256::digest(s.as_bytes()))
    }

    #[test]
    fn rules_parse_by_the_grammar() {
        assert!(parse_rule(MODEL).is_some());
        assert!(parse_rule(TEXT).is_some());
        assert!(parse_rule("/model").is_some());
        assert!(parse_rule("/choices/0/delta/content").is_some());
        for bad in [
            "", "model", "[/type=x]", "[/type]/m", "[/type=]/m", "[type=x]/m", "/a b",
            "/a~2", "[/type=a[b]/m", "/m]", "/m=1",
        ] {
            assert!(parse_rule(bad).is_none(), "{bad:?} should not parse");
        }
        assert!(parse_rule(&format!("/{}", "a".repeat(256))).is_none());
    }

    #[test]
    fn extracts_model_and_text_in_any_piece_size() {
        for piece in [1, 2, 17, 4096] {
            let got = run(STREAM.as_bytes(), piece, "text/event-stream; charset=utf-8");
            assert_eq!(got.model_rule, MODEL);
            assert_eq!(got.response_model, "claude-opus-5-6");
            assert_eq!(got.text_rule, TEXT);
            assert_eq!(got.response_text_sha256, sha_hex("Hello 你好"));
        }
    }

    #[test]
    fn non_event_stream_bodies_give_empty_values() {
        let got = run(STREAM.as_bytes(), 4096, "application/json");
        assert_eq!(got.model_rule, MODEL);
        assert_eq!(got.response_model, "");
        assert_eq!(got.response_text_sha256, "");
    }

    #[test]
    fn no_text_matches_hash_the_empty_string() {
        let body = "data: {\"type\":\"message_start\",\"message\":{\"model\":\"m\"}}\n\n";
        let got = run(body.as_bytes(), 4096, "text/event-stream");
        assert_eq!(got.response_model, "m");
        assert_eq!(got.response_text_sha256, sha_hex(""));
    }

    #[test]
    fn a_broken_json_event_empties_both_values() {
        let body = format!("{STREAM}data: {{\"type\":\"content_block_delta\"\n\n");
        let got = run(body.as_bytes(), 4096, "text/event-stream");
        assert_eq!(got.response_model, "");
        assert_eq!(got.response_text_sha256, "");
        // serde_json rejects a lone surrogate, so the enclave signs nothing rather than guess.
        let lone = "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"\\ud83d\"}}\n\n";
        let got = run(lone.as_bytes(), 4096, "text/event-stream");
        assert_eq!(got.response_text_sha256, "");
    }

    #[test]
    fn an_invalid_model_value_is_left_empty() {
        let body = "data: {\"type\":\"message_start\",\"message\":{\"model\":\"a b\"}}\n\n\
data: {\"type\":\"message_start\",\"message\":{\"model\":\"later\"}}\n\n";
        let got = run(body.as_bytes(), 4096, "text/event-stream");
        assert_eq!(got.response_model, "");
        assert_eq!(got.response_text_sha256, sha_hex(""));
    }

    #[test]
    fn an_unterminated_last_event_is_dropped() {
        let body = "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"a\"}}\n\n\
data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"b\"}}\n";
        let got = run(body.as_bytes(), 4096, "text/event-stream");
        assert_eq!(got.response_text_sha256, sha_hex("a"));
    }

    #[test]
    fn multi_line_data_is_joined_with_lf() {
        let body = "data: {\"type\":\"content_block_delta\",\ndata: \"delta\":{\"type\":\"text_delta\",\"text\":\"x\"}}\n\n";
        let got = run(body.as_bytes(), 3, "text/event-stream");
        assert_eq!(got.response_text_sha256, sha_hex("x"));
    }

    #[test]
    fn an_oversized_event_empties_both_values() {
        let body = format!("data: {{\"t\":\"{}\"}}\n\n", "a".repeat(MAX_EVENT_BYTES));
        let got = run(body.as_bytes(), 65536, "text/event-stream");
        assert_eq!(got.response_text_sha256, "");
    }

    #[test]
    fn invalid_rules_are_not_echoed() {
        let x = Extractor::new(Some("bad"), None, "text/event-stream");
        let got = x.finish();
        assert_eq!(got, Extracted::default());
    }
}
