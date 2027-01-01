// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Rule-driven reading of fields from the request body (v5 and v6 statements).
//
// The parent passes a list of rules with a request; the enclave knows no vendor format. It reads
// the body it sends to the upstream and signs each rule next to what it found there. A user cannot
// compare the request hash once the parent has rewritten the request, but can compare a field they
// set themselves; a verifier checks that the rules are the ones it accepts for the signed host and
// path.
//
// Rule grammar (every byte %x21-7E, at most 256 bytes; at most 16 rules, none of them twice):
//     rule  = 1*( "/" token )        ; RFC 6901 JSON Pointer
//     token = *char                  ; "~0" stands for "~" and "~1" for "/"; no other "~"
// In an object a token names a member. In an array a token that is an index ("0", or digits that
// do not start with "0") names that element and the token "*" names every element: the rule then
// gives the last element in which the rest of the rule leads to a value.
//
// Body processing:
//   - The body is read the way the upstream reads it: decoded by the request's Content-Encoding
//     (gzip, deflate, br, zstd; body_decode.rs), at most 64 MiB once decoded, and parsed as one
//     JSON document with serde_json. It is decoded piece by piece and never held whole. A value
//     no rule leads to is checked for JSON syntax only.
//   - What a rule finds is signed as one of
//       absent               the rule leads to nothing
//       null, true, false
//       number:<text>        an integer that fits 64 bits in base 10; any other number the way
//                            serde_json writes the f64 it read
//       string:<text>        a string of at most 128 bytes, each %x20-7E
//       string-sha256:<hex>  any other string, as the SHA-256 of its UTF-8 bytes
//       object, array        a container; what it holds is not signed
//       ambiguous            a member on the rule's way is given twice in one object (readers
//                            differ in which one they take)
//       unreadable           the body could not be read: more than one Content-Encoding or one
//                            outside the four, a broken coding, over the size limit, not JSON.
//                            Every rule then gives this.

use crate::body_decode::{parse_content_encoding, BodyDecoder, Coding};
use crate::statement::hex;
use serde::de::{DeserializeSeed, Deserializer, Error, IgnoredAny, MapAccess, SeqAccess, Visitor};
use sha2::{Digest, Sha256};
use std::fmt;
use std::io::Read;

pub const MAX_RULES: usize = 16;
pub const MAX_RULE_LEN: usize = 256;
pub const MAX_STRING_LEN: usize = 128;
pub const MAX_DECODED_BYTES: usize = 64 * 1024 * 1024;
const INPUT_PIECE: usize = 16 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    Each,
    Name { name: String, index: Option<usize> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    raw: String,
    tokens: Vec<Token>,
}

/// A rule and what it found, as signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub rule: String,
    pub value: String,
}

fn parse_token(part: &str) -> Option<Token> {
    if part == "*" {
        return Some(Token::Each);
    }
    let mut name = String::with_capacity(part.len());
    let mut chars = part.chars();
    while let Some(c) = chars.next() {
        match c {
            '~' => name.push(match chars.next()? {
                '0' => '~',
                '1' => '/',
                _ => return None,
            }),
            c => name.push(c),
        }
    }
    let is_index = name == "0" || (!name.starts_with('0') && !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()));
    let index = if is_index { name.parse().ok() } else { None };
    Some(Token::Name { name, index })
}

fn parse_rule(raw: &str) -> Option<Rule> {
    if raw.len() > MAX_RULE_LEN || !raw.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return None;
    }
    let tokens = raw.strip_prefix('/')?.split('/').map(parse_token).collect::<Option<Vec<Token>>>()?;
    Some(Rule {
        raw: raw.to_string(),
        tokens,
    })
}

/// The rules of one request. `None` unless there are 1 to 16, each follows the grammar and none
/// is given twice: the request then gets no statement about its fields.
pub fn parse_rules(raw: &[String]) -> Option<Vec<Rule>> {
    if raw.is_empty() || raw.len() > MAX_RULES {
        return None;
    }
    let rules = raw.iter().map(|rule| parse_rule(rule)).collect::<Option<Vec<Rule>>>()?;
    let twice = rules.iter().enumerate().any(|(i, rule)| rules[..i].iter().any(|earlier| earlier.raw == rule.raw));
    (!twice).then_some(rules)
}

/// The coding of the request body, from the headers the request goes out with.
pub fn request_coding<'a>(headers: impl Iterator<Item = (&'a str, &'a str)>) -> Result<Option<Coding>, String> {
    let mut values = headers
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, value)| value);
    let first = values.next();
    if values.next().is_some() {
        return Err("more than one content-encoding".into());
    }
    parse_content_encoding(first)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Found {
    Absent,
    Value(String),
    Ambiguous,
}

/// One value of the document and the rules that lead to it: (rule, tokens already followed).
struct Walk<'a> {
    rules: &'a [Rule],
    at: Vec<(usize, usize)>,
    found: &'a mut [Found],
}

impl Walk<'_> {
    /// Gives the value to the rules that end here.
    fn give(&mut self, value: impl Fn() -> String) {
        for &(rule, depth) in &self.at {
            if depth == self.rules[rule].tokens.len() && self.found[rule] != Found::Ambiguous {
                self.found[rule] = Found::Value(value());
            }
        }
    }

    /// The rules that go on below this value.
    fn onward(&self) -> Vec<(usize, usize)> {
        self.at
            .iter()
            .copied()
            .filter(|&(rule, depth)| depth < self.rules[rule].tokens.len())
            .collect()
    }
}

fn string_value(s: &str) -> String {
    if s.len() <= MAX_STRING_LEN && s.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        format!("string:{s}")
    } else {
        format!("string-sha256:{}", hex(&Sha256::digest(s.as_bytes())))
    }
}

impl<'de> DeserializeSeed<'de> for Walk<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Walk<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E: Error>(mut self) -> Result<(), E> {
        self.give(|| "null".to_string());
        Ok(())
    }

    fn visit_bool<E: Error>(mut self, v: bool) -> Result<(), E> {
        self.give(|| v.to_string());
        Ok(())
    }

    fn visit_i64<E: Error>(mut self, v: i64) -> Result<(), E> {
        self.give(|| format!("number:{v}"));
        Ok(())
    }

    fn visit_u64<E: Error>(mut self, v: u64) -> Result<(), E> {
        self.give(|| format!("number:{v}"));
        Ok(())
    }

    fn visit_f64<E: Error>(mut self, v: f64) -> Result<(), E> {
        // JSON has no number that is not finite, and serde_json refuses one that overflows.
        let text = serde_json::Number::from_f64(v).ok_or_else(|| E::custom("number"))?.to_string();
        self.give(|| format!("number:{text}"));
        Ok(())
    }

    fn visit_str<E: Error>(mut self, v: &str) -> Result<(), E> {
        self.give(|| string_value(v));
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<(), A::Error> {
        self.give(|| "array".to_string());
        let onward = self.onward();
        let mut index = 0usize;
        loop {
            let below: Vec<(usize, usize)> = onward
                .iter()
                .filter(|&&(rule, depth)| match &self.rules[rule].tokens[depth] {
                    Token::Each => true,
                    Token::Name { index: named, .. } => *named == Some(index),
                })
                .map(|&(rule, depth)| (rule, depth + 1))
                .collect();
            let more = if below.is_empty() {
                seq.next_element::<IgnoredAny>()?.is_some()
            } else {
                let element = Walk {
                    rules: self.rules,
                    at: below,
                    found: &mut *self.found,
                };
                seq.next_element_seed(element)?.is_some()
            };
            if !more {
                return Ok(());
            }
            index += 1;
        }
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<(), A::Error> {
        self.give(|| "object".to_string());
        let onward = self.onward();
        let mut seen = vec![false; onward.len()];
        loop {
            let member = Member {
                rules: self.rules,
                onward: &onward,
                seen: &mut seen,
                found: &mut *self.found,
            };
            let Some(below) = map.next_key_seed(member)? else {
                return Ok(());
            };
            if below.is_empty() {
                map.next_value::<IgnoredAny>()?;
            } else {
                map.next_value_seed(Walk {
                    rules: self.rules,
                    at: below,
                    found: &mut *self.found,
                })?;
            }
        }
    }
}

/// A member name of an object: which rules go on into the member's value. A name that a rule
/// follows and that the object gives a second time makes the rule ambiguous.
struct Member<'a> {
    rules: &'a [Rule],
    onward: &'a [(usize, usize)],
    seen: &'a mut [bool],
    found: &'a mut [Found],
}

impl<'de> DeserializeSeed<'de> for Member<'_> {
    type Value = Vec<(usize, usize)>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for Member<'_> {
    type Value = Vec<(usize, usize)>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a member name")
    }

    fn visit_str<E: Error>(self, key: &str) -> Result<Self::Value, E> {
        let mut below = Vec::new();
        for (slot, &(rule, depth)) in self.onward.iter().enumerate() {
            let named = match &self.rules[rule].tokens[depth] {
                Token::Each => key == "*",
                Token::Name { name, .. } => name == key,
            };
            if !named {
                continue;
            }
            if self.seen[slot] {
                self.found[rule] = Found::Ambiguous;
            }
            self.seen[slot] = true;
            below.push((rule, depth + 1));
        }
        Ok(below)
    }
}

/// The body without its coding, a piece at a time.
struct Decoded<'a> {
    input: &'a [u8],
    decoder: Option<BodyDecoder>,
    out: Vec<u8>,
    at: usize,
    left: usize,
}

impl Read for Decoded<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.at == self.out.len() {
            let out = if self.input.is_empty() {
                match self.decoder.take() {
                    Some(decoder) => decoder.finish(self.left),
                    None => return Ok(0),
                }
            } else {
                let Some(decoder) = self.decoder.as_mut() else {
                    return Ok(0);
                };
                let (piece, rest) = self.input.split_at(self.input.len().min(INPUT_PIECE));
                self.input = rest;
                decoder.push(piece, self.left)
            }
            .map_err(std::io::Error::other)?;
            self.left = self.left.saturating_sub(out.len());
            self.out = out;
            self.at = 0;
        }
        let n = buf.len().min(self.out.len() - self.at);
        buf[..n].copy_from_slice(&self.out[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

fn walk(rules: &[Rule], body: &[u8], coding: Option<Coding>) -> Option<Vec<Found>> {
    let mut found = vec![Found::Absent; rules.len()];
    let start = Walk {
        rules,
        at: (0..rules.len()).map(|rule| (rule, 0)).collect(),
        found: &mut found,
    };
    match coding {
        None => {
            if body.len() > MAX_DECODED_BYTES {
                return None;
            }
            let mut parser = serde_json::Deserializer::from_slice(body);
            start.deserialize(&mut parser).ok()?;
            parser.end().ok()?;
        }
        Some(coding) => {
            // `end` reads on to the end of the coded body, so a coding cut short is an error too.
            let mut parser = serde_json::Deserializer::from_reader(Decoded {
                input: body,
                decoder: Some(BodyDecoder::new(coding)),
                out: Vec::new(),
                at: 0,
                left: MAX_DECODED_BYTES,
            });
            start.deserialize(&mut parser).ok()?;
            parser.end().ok()?;
        }
    }
    Some(found)
}

/// What every rule finds in the request body. `coding` is what `request_coding` said.
pub fn read(rules: &[Rule], body: &[u8], coding: Result<Option<Coding>, String>) -> Vec<Field> {
    let found = coding.ok().and_then(|coding| walk(rules, body, coding));
    rules
        .iter()
        .enumerate()
        .map(|(i, rule)| Field {
            rule: rule.raw.clone(),
            value: match found.as_ref().map(|found| &found[i]) {
                None => "unreadable".to_string(),
                Some(Found::Absent) => "absent".to_string(),
                Some(Found::Ambiguous) => "ambiguous".to_string(),
                Some(Found::Value(value)) => value.clone(),
            },
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    fn rules(raw: &[&str]) -> Vec<Rule> {
        parse_rules(&raw.iter().map(|rule| rule.to_string()).collect::<Vec<_>>()).expect("rules")
    }

    fn values(raw: &[&str], body: &str) -> Vec<String> {
        read(&rules(raw), body.as_bytes(), Ok(None)).into_iter().map(|field| field.value).collect()
    }

    fn gzip(body: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(body).unwrap();
        encoder.finish().unwrap()
    }

    const BODY: &str = r#"{"model":"m-1","max_tokens":128000,"temperature":0.7,"stream":true,"stop":null,
        "thinking":{"type":"adaptive","display":"omitted"},
        "messages":[{"role":"user","content":[{"type":"text","text":"hi"}]},
                    {"role":"system","content":[],"output_config":{"effort":"low"}},
                    {"role":"assistant","content":"ok"},
                    {"role":"system","content":[],"output_config":{"effort":"max"}},
                    {"role":"user","content":"again"}],
        "output_config":{"effort":"max"}}"#;

    #[test]
    fn reads_each_kind_of_value() {
        assert_eq!(
            values(
                &[
                    "/output_config/effort",
                    "/max_tokens",
                    "/temperature",
                    "/stream",
                    "/stop",
                    "/thinking",
                    "/thinking/type",
                    "/messages",
                    "/messages/0/role",
                    "/messages/2/content",
                    "/messages/*/output_config/effort",
                    "/thinking/budget_tokens",
                    "/model/x",
                    "/messages/5/role",
                ],
                BODY
            ),
            [
                "string:max",
                "number:128000",
                "number:0.7",
                "true",
                "null",
                "object",
                "string:adaptive",
                "array",
                "string:user",
                "string:ok",
                "string:max",
                "absent",
                "absent",
                "absent",
            ]
        );
    }

    #[test]
    fn every_element_gives_the_last_one_that_has_the_value() {
        let body = r#"{"m":[{"e":"a"},{"e":"b"},{"x":1},[],"c"]}"#;
        assert_eq!(values(&["/m/*/e", "/m/*", "/m/*/x", "/m/*/none"], body), ["string:b", "string:c", "number:1", "absent"]);
        // On an object "*" is a member name like any other.
        assert_eq!(values(&["/*/e", "/*"], r#"{"*":{"e":1},"a":{"e":2}}"#), ["number:1", "object"]);
        // An index is an index only the way JSON Pointer writes it.
        assert_eq!(values(&["/0", "/1", "/01", "/-1"], r#"["a","b"]"#), ["string:a", "string:b", "absent", "absent"]);
        assert_eq!(values(&["/0", "/01"], r#"{"0":1,"01":2}"#), ["number:1", "number:2"]);
    }

    #[test]
    fn numbers_and_strings_are_written_one_way() {
        let body = r#"{"a":-5,"b":18446744073709551615,"c":1.0,"d":1e2,"e":1e400,"f":"","g":"a b=c","h":"\u4f60","i":"line\nbreak"}"#;
        // 1e400 does not fit an f64. serde_json refuses it where a rule reads it; a value no rule
        // leads to is checked for syntax only.
        assert_eq!(values(&["/a", "/e"], body), ["unreadable", "unreadable"]);
        assert_eq!(values(&["/a"], body), ["number:-5"]);
        let long = "x".repeat(MAX_STRING_LEN + 1);
        let sha = |s: &str| format!("string-sha256:{}", hex(&Sha256::digest(s.as_bytes())));
        assert_eq!(
            values(&["/a", "/b", "/c", "/d", "/f", "/g", "/h", "/i"], body),
            [
                "number:-5".to_string(),
                "number:18446744073709551615".to_string(),
                "number:1.0".to_string(),
                "number:100.0".to_string(),
                "string:".to_string(),
                "string:a b=c".to_string(),
                sha("你"),
                sha("line\nbreak"),
            ]
        );
        assert_eq!(values(&["/s"], &format!(r#"{{"s":"{long}"}}"#)), [sha(&long)]);
        assert_eq!(values(&["/s"], &format!(r#"{{"s":"{}"}}"#, &long[1..])), [format!("string:{}", &long[1..])]);
        // No value can hold a line break or pass for another kind.
        assert_eq!(values(&["/s"], r#"{"s":"absent"}"#), ["string:absent"]);
    }

    #[test]
    fn a_member_given_twice_is_ambiguous() {
        assert_eq!(values(&["/a/b", "/c"], r#"{"a":{"b":1},"c":2,"a":{"b":1}}"#), ["ambiguous", "number:2"]);
        assert_eq!(values(&["/a/b"], r#"{"a":{"b":1,"b":2}}"#), ["ambiguous"]);
        // However the name is written.
        assert_eq!(values(&["/a"], r#"{"a":1,"\u0061":1}"#), ["ambiguous"]);
        // One element of several is enough.
        assert_eq!(values(&["/m/*/e"], r#"{"m":[{"e":1,"e":2},{"e":3}]}"#), ["ambiguous"]);
        // A name no rule follows may repeat.
        assert_eq!(values(&["/a"], r#"{"a":1,"b":1,"b":2}"#), ["number:1"]);
    }

    #[test]
    fn a_body_that_cannot_be_read_gives_unreadable_for_every_rule() {
        for body in ["", "{", r#"{"a":1} x"#, r#"{"a":1}{"a":1}"#, "\u{feff}{}", r#"{"a":"\ud800"}"#] {
            assert_eq!(values(&["/a", "/b"], body), ["unreadable", "unreadable"], "{body:?}");
        }
        let one = rules(&["/a"]);
        let value = |body: &[u8], coding| read(&one, body, coding)[0].value.clone();
        assert_eq!(value(br#"{"a":1}"#, Err("two".into())), "unreadable");
        // Plain bytes under a coding, and a coded body cut short.
        assert_eq!(value(br#"{"a":1}"#, Ok(Some(Coding::Gzip))), "unreadable");
        let coded = gzip(br#"{"a":1}"#);
        assert_eq!(value(&coded, Ok(Some(Coding::Gzip))), "number:1");
        assert_eq!(value(&coded[..coded.len() - 4], Ok(Some(Coding::Gzip))), "unreadable");
        assert_eq!(value(&coded, Ok(None)), "unreadable");
        assert_eq!(value(b"", Ok(Some(Coding::Gzip))), "unreadable");
    }

    #[test]
    fn reads_a_coded_body_of_any_size_without_holding_it() {
        let filler = "y".repeat(3 * 1024 * 1024);
        let body = format!(r#"{{"pad":"{filler}","list":[{{"pad":"{filler}"}},{{"k":"v"}}],"n":7}}"#);
        let want = ["number:7", "string:v", "absent"];
        let three = rules(&["/n", "/list/*/k", "/pad/x"]);
        let got = |body: &[u8], coding| read(&three, body, Ok(coding)).into_iter().map(|f| f.value).collect::<Vec<_>>();
        assert_eq!(got(body.as_bytes(), None), want);
        assert_eq!(got(&gzip(body.as_bytes()), Some(Coding::Gzip)), want);
        assert_eq!(got(&zstd::stream::encode_all(body.as_bytes(), 3).unwrap(), Some(Coding::Zstd)), want);
        // Two gzip members one after the other are one body (RFC 1952).
        let (head, tail) = body.as_bytes().split_at(body.len() / 2);
        assert_eq!(got(&[gzip(head), gzip(tail)].concat(), Some(Coding::Gzip)), want);
    }

    #[test]
    fn a_body_over_the_limit_once_decoded_is_unreadable() {
        let one = rules(&["/a"]);
        let mut body = br#"{"a":1,"pad":""#.to_vec();
        body.resize(MAX_DECODED_BYTES + 1 - 2, b'y');
        body.extend_from_slice(br#""}"#);
        assert_eq!(body.len(), MAX_DECODED_BYTES + 1);
        assert_eq!(read(&one, &body, Ok(None))[0].value, "unreadable");
        assert_eq!(read(&one, &gzip(&body), Ok(Some(Coding::Gzip)))[0].value, "unreadable");
        body.remove(20);
        assert_eq!(read(&one, &body, Ok(None))[0].value, "number:1");
        assert_eq!(read(&one, &gzip(&body), Ok(Some(Coding::Gzip)))[0].value, "number:1");
    }

    #[test]
    fn rules_follow_the_grammar() {
        let list = |raw: &[&str]| parse_rules(&raw.iter().map(|rule| rule.to_string()).collect::<Vec<_>>());
        for good in ["/a", "/a/b/0/*", "/", "//", "/a~0b~1c", "/*"] {
            assert!(list(&[good]).is_some(), "{good}");
        }
        for bad in ["", "a", "a/b", "/a b", "/a\n", "/~", "/a~2", "/\u{4f60}"] {
            assert!(list(&[bad]).is_none(), "{bad:?}");
        }
        assert!(list(&[&format!("/{}", "a".repeat(MAX_RULE_LEN - 1))]).is_some());
        assert!(list(&[&format!("/{}", "a".repeat(MAX_RULE_LEN))]).is_none());
        assert!(list(&[]).is_none());
        assert!(list(&["/a", "/a"]).is_none());
        assert!(list(&["/a", "/b", "bad"]).is_none());
        let many: Vec<String> = (0..=MAX_RULES).map(|i| format!("/r{i}")).collect();
        assert!(parse_rules(&many[..MAX_RULES]).is_some());
        assert!(parse_rules(&many).is_none());
        // "~0" and "~1" name members with "~" and "/" in them.
        assert_eq!(values(&["/a~0b~1c"], r#"{"a~b/c":1}"#), ["number:1"]);
        assert_eq!(values(&["/", "//"], r#"{"":{"":2}}"#), ["object", "number:2"]);
    }

    #[test]
    fn the_coding_comes_from_the_headers_the_request_goes_out_with() {
        let coding = |headers: &[(&'static str, &'static str)]| request_coding(headers.iter().copied());
        assert_eq!(coding(&[("content-type", "application/json")]), Ok(None));
        assert_eq!(coding(&[("Content-Encoding", "gzip")]), Ok(Some(Coding::Gzip)));
        assert_eq!(coding(&[("content-encoding", " ZSTD ")]), Ok(Some(Coding::Zstd)));
        assert_eq!(coding(&[("content-encoding", "identity")]), Ok(None));
        assert!(coding(&[("content-encoding", "gzip"), ("Content-Encoding", "gzip")]).is_err());
        assert!(coding(&[("content-encoding", "gzip, br")]).is_err());
        assert!(coding(&[("content-encoding", "compress")]).is_err());
    }
}
