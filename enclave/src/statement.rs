// SPDX-License-Identifier: MIT OR Apache-2.0
//
// The signed statement: `tee-exchange-v2` (route fields + request/response body hashes) and
// `tee-exchange-v3` (the same lines, response hash over the decoded body, then the two
// extraction rules with their results), and `tee-exchange-v4` for one turn on a WebSocket
// connection (the v3 lines, then the rules of ws_turn.rs). `tee-exchange-v5` is v3 and
// `tee-exchange-v6` is v4 with the request rules and what they found at the end
// (request_fields.rs). One Ed25519 signature covers the whole block.
// Byte layout: docs/proof-of-observation-protocol-v1.md §5; golden vectors:
// signing-vectors.json `cases_v2` ... `cases_v6`.

use crate::extract::Extracted;
use crate::request_fields::Field;

pub const DOMAIN_V2: &str = "tee-exchange-v2";
pub const DOMAIN_V3: &str = "tee-exchange-v3";
pub const DOMAIN_V4: &str = "tee-exchange-v4";
pub const DOMAIN_V5: &str = "tee-exchange-v5";
pub const DOMAIN_V6: &str = "tee-exchange-v6";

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
    turn_lines(DOMAIN_V4, f, x, message_rule, context_rule, request_context).into_bytes()
}

/// v5 = the v3 lines under the v5 domain, then every request rule followed by what it found in
/// the request body. Rules and values are CR/LF-free by the grammar in request_fields.rs.
pub fn build_v5_statement(f: &StatementFields, x: &Extracted, request_fields: &[Field]) -> Vec<u8> {
    let mut out = extracted_lines(DOMAIN_V5, f, x);
    push_request_fields(&mut out, request_fields);
    out.into_bytes()
}

/// v6 = the v4 lines under the v6 domain, then the request rules as in v5, read from the request
/// message of the turn.
pub fn build_v6_statement(
    f: &StatementFields,
    x: &Extracted,
    message_rule: &str,
    context_rule: &str,
    request_context: &str,
    request_fields: &[Field],
) -> Vec<u8> {
    let mut out = turn_lines(DOMAIN_V6, f, x, message_rule, context_rule, request_context);
    push_request_fields(&mut out, request_fields);
    out.into_bytes()
}

fn turn_lines(
    domain: &str,
    f: &StatementFields,
    x: &Extracted,
    message_rule: &str,
    context_rule: &str,
    request_context: &str,
) -> String {
    let mut out = extracted_lines(domain, f, x);
    out.push_str(&format!("message-rule={message_rule}\n"));
    out.push_str(&format!("context-rule={context_rule}\n"));
    out.push_str(&format!("request-context={request_context}\n"));
    out
}

fn push_request_fields(out: &mut String, request_fields: &[Field]) {
    for field in request_fields {
        out.push_str(&format!("request-field-rule={}\n", field.rule));
        out.push_str(&format!("request-field-value={}\n", field.value));
    }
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
    use crate::request_fields;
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
        cases_v5: Vec<Value>,
        cases_v6: Vec<Value>,
    }

    fn text(value: &Value) -> String {
        value.as_str().expect("string").to_string()
    }

    fn request_rules(c: &Value) -> Vec<request_fields::Rule> {
        let raw: Vec<String> = c["request_rules"].as_array().expect("rules").iter().map(text).collect();
        request_fields::parse_rules(&raw).expect("request rules")
    }

    /// The hand-written values of the fixture: the enclave has to read the same ones.
    fn expected_fields(c: &Value) -> Vec<Field> {
        c["expected"]["request_fields"]
            .as_array()
            .expect("fields")
            .iter()
            .map(|field| Field {
                rule: text(&field["rule"]),
                value: text(&field["value"]),
            })
            .collect()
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

    #[test]
    fn v5_request_fields_and_statement_match_frozen_vectors() {
        let fx = fixture();
        assert!(!fx.cases_v5.is_empty(), "cases_v5 为空");
        for c in &fx.cases_v5 {
            let name = text(&c["name"]);
            let request = B64.decode(text(&c["request_body_b64"])).expect("req b64");
            let response = B64.decode(text(&c["response_body_b64"])).expect("resp b64");
            let headers: Vec<(&str, &str)> = c["request_content_encoding"]
                .as_str()
                .map(|coding| ("Content-Encoding", coding))
                .into_iter()
                .collect();
            let fields = request_fields::read(
                &request_rules(c),
                &request,
                request_fields::request_coding(headers.iter().copied()),
            );
            assert_eq!(fields, expected_fields(c), "fields [{name}]");
            let content_type = text(&c["resp_content_type"]);
            let mut x = Extractor::new(c["model_rule"].as_str(), c["text_rule"].as_str(), &content_type);
            x.push(&response);
            let statement = build_v5_statement(
                &StatementFields {
                    nonce_b64: &text(&c["nonce_b64"]),
                    upstream_host: &text(&c["upstream_host"]),
                    upstream_path: &text(&c["upstream_path"]),
                    http_method: &text(&c["http_method"]),
                    http_status: c["http_status"].as_u64().expect("status") as u16,
                    resp_content_type: &content_type,
                    request_body_sha256_hex: &hex(&Sha256::digest(&request)),
                    response_body_sha256_hex: &hex(&Sha256::digest(&response)),
                },
                &x.finish(),
                &fields,
            );
            assert_eq!(String::from_utf8(statement.clone()).unwrap(), text(&c["expected"]["statement"]), "v5 [{name}]");
            assert_eq!(hex(&statement), text(&c["expected"]["statement_hex"]), "v5 hex [{name}]");
        }
    }

    #[test]
    fn v6_turn_with_request_fields_matches_frozen_vectors() {
        let fx = fixture();
        assert!(!fx.cases_v6.is_empty(), "cases_v6 为空");
        for c in &fx.cases_v6 {
            let name = text(&c["name"]);
            let rules = parse_rules(&text(&c["message_rule"]), &text(&c["context_rule"])).expect("rules");
            let mut turns = Turns::new(rules, Some(text(&c["model_rule"])), Some(text(&c["text_rule"])))
                .with_request_rules(Some(request_rules(c)));
            turns.begin(text(&c["nonce_b64"])).unwrap();
            turns.sent(text(&c["request_message"]).as_bytes()).unwrap();
            let mut signable = None;
            for message in c["messages"].as_array().unwrap() {
                assert!(signable.is_none(), "ended early [{name}]");
                signable = turns.received(text(message).as_bytes()).unwrap();
            }
            let got = signable.expect("an end");
            let fields = got.request_fields.expect("request fields");
            assert_eq!(fields, expected_fields(c), "fields [{name}]");
            let statement = build_v6_statement(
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
                &fields,
            );
            assert_eq!(String::from_utf8(statement).unwrap(), text(&c["expected"]["statement"]), "v6 [{name}]");
        }
    }
}
