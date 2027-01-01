// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Turns on one WebSocket connection (v4 statements): one message to the upstream, then its answer.
//
// The parent passes two rules when it opens the connection; the enclave knows no vendor format.
// It applies them to what it reads (ws_read.rs) and signs their text, so a verifier can check that
// they are the ones it accepts for the signed host and path.
//
//     message-rule = "event=/" name ";send=" types [ ";skip=" types ] ";end=" types
//     context-rule = "/" name
//     types        = type *( "," type )     ; in `send` and `skip` a type may end in ".*": any with that start
//     name, type   = 1*( ALPHA / DIGIT / "_" / "-" / "." )
//
//   - `event` names the top-level member that holds a message's type. A message whose type `send`
//     covers and `skip` does not is part of the answer. It is signed, and given to the user, as one
//     server-sent event: "event: " type LF "data: " message LF LF. Other messages are not, and the
//     rule says so.
//   - `end` lists the types that end an answer. Without one there is no statement.
//   - `context-rule` names the top-level member of the request that says which earlier answer it
//     goes on from. Its value is signed; empty means the request carries everything itself.
//
// What the parent could use to get a statement about something else is refused: an answer that
// comes before its request, a second request, a message outside a turn.

use crate::extract::{Extracted, Extractor};
use crate::request_fields::{self, Field};
use crate::statement::hex;
use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const MAX_RULE_LEN: usize = 256;
const MAX_VALUE_LEN: usize = 128;
/// Of one answer, as server-sent events; the same limit as an HTTP response body.
pub const MAX_ANSWER_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug)]
pub struct Rules {
    pub message_rule: String,
    pub context_rule: String,
    event: String,
    send: Vec<String>,
    skip: Vec<String>,
    end: Vec<String>,
}

impl Rules {
    fn answers(&self, kind: &str) -> bool {
        let listed = |list: &[String]| list.iter().any(|entry| covers(entry, kind));
        listed(&self.send) && !listed(&self.skip)
    }
}

fn name(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// `None` if a rule does not follow the grammar.
pub fn parse_rules(message_rule: &str, context_rule: &str) -> Option<Rules> {
    if message_rule.len() > MAX_RULE_LEN || context_rule.len() > MAX_RULE_LEN {
        return None;
    }
    let types = |part: &str, key: &str| -> Option<Vec<String>> {
        Some(part.strip_prefix(key)?.split(',').map(str::to_string).collect())
    };
    let mut parts = message_rule.split(';').peekable();
    let rules = Rules {
        message_rule: message_rule.to_string(),
        context_rule: context_rule.to_string(),
        event: parts.next()?.strip_prefix("event=/")?.to_string(),
        send: types(parts.next()?, "send=")?,
        skip: match parts.next_if(|part| part.starts_with("skip=")) {
            Some(part) => types(part, "skip=")?,
            None => Vec::new(),
        },
        end: types(parts.next()?, "end=")?,
    };
    let start = |t: &str| name(t.strip_suffix('*').filter(|p| p.ends_with('.')).unwrap_or(t));
    let valid = parts.next().is_none()
        && name(&rules.event)
        && name(context_rule.strip_prefix('/')?)
        && rules.send.iter().chain(&rules.skip).all(|t| start(t))
        && rules.end.iter().all(|t| name(t) && rules.answers(t));
    valid.then_some(rules)
}

fn covers(entry: &str, kind: &str) -> bool {
    match entry.strip_suffix('*') {
        Some(start) => kind.starts_with(start),
        None => kind == entry,
    }
}

/// What the statement of a finished turn is made of.
#[derive(Debug)]
pub struct Signable {
    pub nonce: String,
    pub request_sha256: String,
    pub request_context: String,
    pub response_sha256: String,
    pub extracted: Extracted,
    /// What the request rules found in the request message (a v6 statement); `None` without rules.
    pub request_fields: Option<Vec<Field>>,
}

pub struct Turns {
    rules: Rules,
    model_rule: Option<String>,
    text_rule: Option<String>,
    request_rules: Option<Vec<request_fields::Rule>>,
    open: Option<Turn>,
}

/// The request of a turn once it was sent.
struct Request {
    sha256: String,
    context: String,
    fields: Option<Vec<Field>>,
}

struct Turn {
    nonce: String,
    request: Option<Request>,
    hash: Sha256,
    bytes: usize,
    extractor: Extractor,
}

impl Turns {
    pub fn new(rules: Rules, model_rule: Option<String>, text_rule: Option<String>) -> Turns {
        Turns {
            rules,
            model_rule,
            text_rule,
            request_rules: None,
            open: None,
        }
    }

    /// Rules to read from every request message (request_fields.rs).
    pub fn with_request_rules(mut self, request_rules: Option<Vec<request_fields::Rule>>) -> Turns {
        self.request_rules = request_rules;
        self
    }

    pub fn rules(&self) -> &Rules {
        &self.rules
    }

    pub fn begin(&mut self, nonce: String) -> Result<(), String> {
        if self.open.is_some() {
            return Err("a turn is still open".into());
        }
        self.open = Some(Turn {
            nonce,
            request: None,
            hash: Sha256::new(),
            bytes: 0,
            extractor: Extractor::new(
                self.model_rule.as_deref(),
                self.text_rule.as_deref(),
                "text/event-stream",
            ),
        });
        Ok(())
    }

    /// A message on its way to the upstream.
    pub fn sent(&mut self, message: &[u8]) -> Result<(), String> {
        let turn = self
            .open
            .as_mut()
            .filter(|turn| turn.request.is_none())
            .ok_or("request outside a turn")?;
        let context = string_member(message, &self.rules.context_rule[1..])?.unwrap_or_default();
        turn.request = Some(Request {
            sha256: hex(&Sha256::digest(message)),
            context,
            // A message is what the upstream reads: the connection's own coding is undone before.
            fields: self.request_rules.as_ref().map(|rules| request_fields::read(rules, message, Ok(None))),
        });
        Ok(())
    }

    /// A message from the upstream. `Some` when it ends the answer.
    pub fn received(&mut self, message: &[u8]) -> Result<Option<Signable>, String> {
        let kind = string_member(message, &self.rules.event)?.unwrap_or_default();
        if !self.rules.answers(&kind) {
            return Ok(None);
        }
        let turn = self
            .open
            .as_mut()
            .filter(|turn| turn.request.is_some())
            .ok_or("answer without a request")?;
        // It would end the line, and what follows could pass for another event.
        if message.iter().any(|b| matches!(b, b'\r' | b'\n')) {
            return Err("line break in a message".into());
        }
        for part in [b"event: ".as_slice(), kind.as_bytes(), b"\ndata: ", message, b"\n\n"] {
            turn.bytes += part.len();
            turn.hash.update(part);
            turn.extractor.push(part);
        }
        if turn.bytes > MAX_ANSWER_BYTES {
            return Err("answer too large".into());
        }
        if !self.rules.end.contains(&kind) {
            return Ok(None);
        }
        let turn = self.open.take().expect("checked above");
        let request = turn.request.expect("checked above");
        Ok(Some(Signable {
            nonce: turn.nonce,
            request_sha256: request.sha256,
            request_context: request.context,
            response_sha256: hex(&turn.hash.finalize()),
            extracted: turn.extractor.finish(),
            request_fields: request.fields,
        }))
    }
}

/// A top-level string member of a JSON object, read without building the rest: a request is up to
/// 100 MiB. A member given twice is an error, because readers differ in which one they take.
fn string_member(json: &[u8], member: &str) -> Result<Option<String>, String> {
    struct Find<'a>(&'a str);
    impl<'de> Visitor<'de> for Find<'_> {
        type Value = Vec<Value>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("an object")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut found = Vec::new();
            while let Some(key) = map.next_key::<String>()? {
                if key == self.0 {
                    found.push(map.next_value()?);
                } else {
                    map.next_value::<IgnoredAny>()?;
                }
            }
            Ok(found)
        }
    }
    let mut parser = serde_json::Deserializer::from_slice(json);
    // Without the parser's reason, which may quote the message: the parent logs this.
    let mut found = parser
        .deserialize_map(Find(member))
        .and_then(|found| parser.end().map(|()| found))
        .map_err(|_| "message is not a JSON object")?;
    match (found.pop(), found.is_empty()) {
        (_, false) => Err(format!("member {member} given twice")),
        (None | Some(Value::Null), _) => Ok(None),
        (Some(Value::String(s)), _)
            if s.len() <= MAX_VALUE_LEN && s.bytes().all(|b| (0x21..=0x7e).contains(&b)) =>
        {
            Ok(Some(s))
        }
        _ => Err(format!("member {member} is not a short plain string")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MESSAGE_RULE: &str = "event=/type;send=response.*,error;skip=response.meta;end=response.completed,error";
    const REQUEST: &[u8] = br#"{"type":"response.create","previous_response_id":"resp_1","input":[{"previous_response_id":"no"}]}"#;
    const DELTA: &[u8] = r#"{"type":"response.output_text.delta","delta":"你好"}"#.as_bytes();
    const END: &[u8] = br#"{"type":"response.completed","response":{"model":"m-1"}}"#;

    fn turns() -> Turns {
        Turns::new(
            parse_rules(MESSAGE_RULE, "/previous_response_id").unwrap(),
            Some("[/type=response.completed]/response/model".into()),
            Some("[/type=response.output_text.delta]/delta".into()),
        )
    }

    fn sha(bytes: &[u8]) -> String {
        hex(&Sha256::digest(bytes))
    }

    #[test]
    fn signs_each_answer_as_the_events_a_user_receives() {
        let mut turns = turns();
        for nonce in ["bm9uY2U=", "Mg=="] {
            turns.begin(nonce.into()).unwrap();
            turns.sent(REQUEST).unwrap();
            assert!(turns.received(br#"{"type":"codex.rate_limits","balance":"9"}"#).unwrap().is_none());
            assert!(turns.received(br#"{"type":"response.meta"}"#).unwrap().is_none());
            assert!(turns.received(DELTA).unwrap().is_none());
            let signed = turns.received(END).unwrap().unwrap();
            let sse = [b"event: response.output_text.delta\ndata: ".as_slice(), DELTA, b"\n\nevent: response.completed\ndata: ", END, b"\n\n"].concat();
            assert_eq!(signed.nonce, nonce);
            assert_eq!(signed.request_sha256, sha(REQUEST));
            assert_eq!(signed.request_context, "resp_1");
            assert_eq!(signed.response_sha256, sha(&sse));
            assert_eq!(signed.extracted.response_model, "m-1");
            assert_eq!(signed.extracted.response_text_sha256, sha("你好".as_bytes()));
            // Between turns the upstream may still say what is not part of an answer.
            assert!(turns.received(br#"{"type":"codex.other"}"#).unwrap().is_none());
        }
        turns.begin("Mw==".into()).unwrap();
        turns.sent(br#"{"input":[],"previous_response_id":null}"#).unwrap();
        turns.received(DELTA).unwrap();
        assert_eq!(turns.received(END).unwrap().unwrap().request_context, "");
    }

    #[test]
    fn refuses_what_would_put_a_statement_on_something_else() {
        let opened = || {
            let mut turns = turns();
            turns.begin("bg==".into()).unwrap();
            turns
        };
        let asked = || {
            let mut turns = opened();
            turns.sent(REQUEST).unwrap();
            turns
        };
        assert!(turns().received(DELTA).is_err(), "an answer with no turn open");
        assert!(turns().sent(REQUEST).is_err(), "a request nobody is told of");
        assert!(opened().received(DELTA).is_err(), "an answer to something sent before the turn");
        assert!(asked().sent(REQUEST).is_err(), "a second request in a turn");
        assert!(asked().begin("bg==".into()).is_err(), "a new turn before the answer ended");
        let mut cut = asked();
        assert!(cut.received(DELTA).unwrap().is_none(), "an answer that was cut short");
        assert!(asked().received(b"{\"type\":\"response.x\",\n\"a\":1}").is_err(), "a forged event");
        assert!(asked().received(br#"{"type":"response.x\ndata: y"}"#).is_err(), "a forged line");
        assert!(asked().received(br#"{"type":"codex.x","type":"response.completed"}"#).is_err(), "two types");
        assert!(opened().sent(br#"{"previous_response_id":"a","previous_response_id":"b"}"#).is_err(), "two contexts");
        for request in [b"[]".as_slice(), b"{", b"{} {}", br#"{"previous_response_id":7}"#] {
            assert!(opened().sent(request).is_err());
        }
        let quoted = opened().sent(br#""what the user wrote""#).unwrap_err();
        assert_eq!(quoted, "message is not a JSON object");
    }

    #[test]
    fn accepts_only_rules_that_follow_the_grammar() {
        for (message, context) in [
            ("", "/a"),
            ("event=/type;send=response.*;end=response.completed", ""),
            ("event=/type;send=response.*;end=response.completed", "/a/b"),
            ("event=/a/b;send=x;end=x", "/a"),
            ("event=/type;send=response.*;end=error", "/a"),
            ("event=/type;send=*;end=x", "/a"),
            ("event=/type;send=resp*;end=response.completed", "/a"),
            ("event=/type;send=x;end=x;also=y", "/a"),
            ("event=/type;send=x.*;skip=x.y;end=x.y", "/a"),
            ("event=/type;send=x.*;skip=;end=x.y", "/a"),
            ("event=/type;skip=x.y;send=x.*;end=x.z", "/a"),
            ("event=/type;send=x\n;end=x", "/a"),
            ("event=/type;send=x,;end=x", "/a"),
            ("send=x;event=/type;end=x", "/a"),
        ] {
            assert!(parse_rules(message, context).is_none(), "{message:?} {context:?}");
        }
    }
}
