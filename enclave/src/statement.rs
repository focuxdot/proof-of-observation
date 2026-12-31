// SPDX-License-Identifier: MIT OR Apache-2.0
//
// The signed statement: `tee-exchange-v2` (route fields + request/response body hashes) and
// `tee-exchange-v3` (the same lines, response hash over the decoded body, then the two
// extraction rules with their results), and `tee-exchange-v4` for one turn on a WebSocket
// connection (the v3 lines, then the rules of ws_turn.rs). One Ed25519 signature covers the whole block.
// Byte layout: docs/proof-of-observation-protocol-v1.md §5; golden vectors:
// signing-vectors.json `cases_v2` / `cases_v3` / `cases_v4`.

use crate::extract::Extracted;

pub const DOMAIN_V2: &str = "tee-exchange-v2";
pub const DOMAIN_V3: &str = "tee-exchange-v3";
pub const DOMAIN_V4: &str = "tee-exchange-v4";

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn path_no_query(p: &str) -> &str {
    match p.find('?') {
        Some(i) => &p[..i],
        None => p,
    }
}
/// The route and body fields shared by every statement version.
pub struct StatementFields<'a> {
    pub nonce_b64: &'a str,
    pub upstream_host: &'a str,
    pub upstream_path: &'a str,
    pub http_method: &'a str,
    pub http_status: u16,
    pub resp_content_type: &'a str,
    pub request_body_sha256_hex: &'a str,
    pub response_body_sha256_hex: &'a str,
}

pub fn statement_base(domain: &str, f: &StatementFields) -> String {
    let mut out = String::new();
    out.push_str(domain);
    out.push('\n');
    out.push_str(&format!("nonce={}\n", f.nonce_b64));
    out.push_str(&format!("upstream-host={}\n", f.upstream_host.to_lowercase()));
    out.push_str(&format!("upstream-path={}\n", path_no_query(f.upstream_path)));
    out.push_str(&format!("http-method={}\n", f.http_method.to_uppercase()));
    out.push_str(&format!("http-status={}\n", f.http_status));
    out.push_str(&format!("resp-content-type={}\n", f.resp_content_type));
    out.push_str(&format!(
        "request-body-sha256={}\n",
        f.request_body_sha256_hex
    ));
    out.push_str(&format!(
        "response-body-sha256={}\n",
        f.response_body_sha256_hex
    ));
    out
}

#[allow(clippy::too_many_arguments)]
pub fn build_v2_statement(
    nonce_b64: &str,
    upstream_host: &str,
    upstream_path: &str,
    http_method: &str,
    http_status: u16,
    resp_content_type: &str,
    request_body_sha256_hex: &str,
    response_body_sha256_hex: &str,
) -> Vec<u8> {
    statement_base(
        DOMAIN_V2,
        &StatementFields {
            nonce_b64,
            upstream_host,
            upstream_path,
            http_method,
            http_status,
            resp_content_type,
            request_body_sha256_hex,
            response_body_sha256_hex,
        },
    )
    .into_bytes()
}

/// v3 = the v2 lines under the v3 domain (response hash over the decoded body), then the two
/// extraction rules, each followed by its result. Every extracted value is CR/LF-free by
/// construction (extract.rs grammar and model check; the text result is hex).
pub fn build_v3_statement(f: &StatementFields, x: &Extracted) -> Vec<u8> {
    extracted_lines(DOMAIN_V3, f, x).into_bytes()
}

/// v4 = the v3 lines under the v4 domain, with the method and status of the WebSocket handshake,
/// the request message's hash and the hash of the answer as server-sent events; then the two rules
/// and the context value, all CR/LF-free by the grammar in ws_turn.rs.
pub fn build_v4_statement(
    f: &StatementFields,
    x: &Extracted,
    message_rule: &str,
    context_rule: &str,
    request_context: &str,
) -> Vec<u8> {
    let mut out = extracted_lines(DOMAIN_V4, f, x);
    out.push_str(&format!("message-rule={message_rule}\n"));
    out.push_str(&format!("context-rule={context_rule}\n"));
    out.push_str(&format!("request-context={request_context}\n"));
    out.into_bytes()
}

fn extracted_lines(domain: &str, f: &StatementFields, x: &Extracted) -> String {
    let mut out = statement_base(domain, f);
    out.push_str(&format!("model-rule={}\n", x.model_rule));
    out.push_str(&format!("response-model={}\n", x.response_model));
    out.push_str(&format!("text-rule={}\n", x.text_rule));
    out.push_str(&format!("response-text-sha256={}\n", x.response_text_sha256));
    out
}


#[cfg(test)]
mod golden {
    use super::*;
    use crate::extract::Extractor;
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    use crate::ws_turn::{parse_rules, Turns};
    use serde::Deserialize;
    use serde_json::Value;
    use sha2::{Digest, Sha256};

    #[derive(Deserialize)]
    struct Expected {
        statement: String,
        statement_hex: String,
        request_body_sha256: String,
        response_body_sha256: String,
        #[serde(default)]
        model_rule: String,
        #[serde(default)]
        response_model: String,
        #[serde(default)]
        text_rule: String,
        #[serde(default)]
        response_text_sha256: String,
    }
    #[derive(Deserialize)]
    struct Case {
        name: String,
        nonce_b64: String,
        upstream_host: String,
        upstream_path: String,
        http_method: String,
        http_status: u16,
        resp_content_type: String,
        request_body_b64: String,
        response_body_b64: String,
        #[serde(default)]
        model_rule: Option<String>,
        #[serde(default)]
        text_rule: Option<String>,
        expected: Expected,
    }
    #[derive(Deserialize)]
    struct Fixture {
        cases_v2: Vec<Case>,
        cases_v3: Vec<Case>,
        cases_v4: Vec<Value>,
    }

    fn fixture() -> Fixture {
        serde_json::from_str(include_str!("../signing-vectors.json")).expect("parse fixture")
    }

    fn hashes(c: &Case) -> (String, String) {
        let req = B64.decode(c.request_body_b64.as_bytes()).expect("req b64");
        let resp = B64.decode(c.response_body_b64.as_bytes()).expect("resp b64");
        let req_hex = hex(&Sha256::digest(&req));
        let resp_hex = hex(&Sha256::digest(&resp));
        assert_eq!(req_hex, c.expected.request_body_sha256, "req hash [{}]", c.name);
        assert_eq!(resp_hex, c.expected.response_body_sha256, "resp hash [{}]", c.name);
        (req_hex, resp_hex)
    }

    #[test]
    fn v2_statement_matches_frozen_vectors() {
        let fx = fixture();
        assert!(!fx.cases_v2.is_empty(), "cases_v2 为空");
        for c in &fx.cases_v2 {
            let (req_hex, resp_hex) = hashes(c);
            let stmt = build_v2_statement(
                &c.nonce_b64,
                &c.upstream_host,
                &c.upstream_path,
                &c.http_method,
                c.http_status,
                &c.resp_content_type,
                &req_hex,
                &resp_hex,
            );
            assert_eq!(String::from_utf8(stmt.clone()).unwrap(), c.expected.statement, "v2 [{}]", c.name);
            assert_eq!(hex(&stmt), c.expected.statement_hex, "v2 hex [{}]", c.name);
        }
    }

    #[test]
    fn v3_extraction_and_statement_match_frozen_vectors() {
        let fx = fixture();
        assert!(!fx.cases_v3.is_empty(), "cases_v3 为空");
        for c in &fx.cases_v3 {
            let (req_hex, resp_hex) = hashes(c);
            let body = B64.decode(c.response_body_b64.as_bytes()).unwrap();
            for piece in [usize::MAX, 1, 7] {
                let mut x = Extractor::new(
                    c.model_rule.as_deref(),
                    c.text_rule.as_deref(),
                    &c.resp_content_type,
                );
                for chunk in body.chunks(piece.min(body.len().max(1))) {
                    x.push(chunk);
                }
                let got = x.finish();
                assert_eq!(got.model_rule, c.expected.model_rule, "model_rule [{}]", c.name);
                assert_eq!(got.response_model, c.expected.response_model, "model [{}]", c.name);
                assert_eq!(got.text_rule, c.expected.text_rule, "text_rule [{}]", c.name);
                assert_eq!(
                    got.response_text_sha256, c.expected.response_text_sha256,
                    "text [{}] piece {piece}",
                    c.name
                );
                let stmt = build_v3_statement(
                    &StatementFields {
                        nonce_b64: &c.nonce_b64,
                        upstream_host: &c.upstream_host,
                        upstream_path: &c.upstream_path,
                        http_method: &c.http_method,
                        http_status: c.http_status,
                        resp_content_type: &c.resp_content_type,
                        request_body_sha256_hex: &req_hex,
                        response_body_sha256_hex: &resp_hex,
                    },
                    &got,
                );
                assert_eq!(String::from_utf8(stmt.clone()).unwrap(), c.expected.statement, "v3 [{}]", c.name);
                assert_eq!(hex(&stmt), c.expected.statement_hex, "v3 hex [{}]", c.name);
            }
        }
    }

    #[test]
    fn v4_turn_and_statement_match_frozen_vectors() {
        let fx = fixture();
        assert!(!fx.cases_v4.is_empty(), "cases_v4 为空");
        for c in &fx.cases_v4 {
            let text = |value: &Value| value.as_str().expect("string").to_string();
            let name = text(&c["name"]);
            let rules = parse_rules(&text(&c["message_rule"]), &text(&c["context_rule"])).expect("rules");
            let mut turns = Turns::new(rules, Some(text(&c["model_rule"])), Some(text(&c["text_rule"])));
            turns.begin(text(&c["nonce_b64"])).unwrap();
            turns.sent(text(&c["request_message"]).as_bytes()).unwrap();
            let messages = c["messages"].as_array().unwrap();
            let mut signable = None;
            for message in messages {
                assert!(signable.is_none(), "ended early [{name}]");
                signable = turns.received(text(message).as_bytes()).unwrap();
            }
            let got = signable.expect("an end");
            assert_eq!(got.request_sha256, c["expected"]["request_body_sha256"], "req hash [{name}]");
            assert_eq!(got.response_sha256, c["expected"]["response_body_sha256"], "resp hash [{name}]");
            let statement = build_v4_statement(
                &StatementFields {
                    nonce_b64: &got.nonce,
                    upstream_host: &text(&c["upstream_host"]),
                    upstream_path: &text(&c["upstream_path"]),
                    http_method: &text(&c["http_method"]),
                    http_status: 101,
                    resp_content_type: &text(&c["resp_content_type"]),
                    request_body_sha256_hex: &got.request_sha256,
                    response_body_sha256_hex: &got.response_sha256,
                },
                &got.extracted,
                &turns.rules().message_rule,
                &turns.rules().context_rule,
                &got.request_context,
            );
            assert_eq!(String::from_utf8(statement).unwrap(), text(&c["expected"]["statement"]), "v4 [{name}]");
        }
    }
}
