# Proof-of-Observation Protocol, Version 1

Status: **Draft Standard**
Signing domains: `tee-exchange-v2`, `tee-exchange-v3` (§5.5), `tee-exchange-v4` (§5.6), `tee-exchange-v5` and `tee-exchange-v6` (§5.7)
Wire versions: `2`, `3`, `4`, `5`, `6`

## Abstract

The Proof-of-Observation Protocol lets the **end user of an API relay**
cryptographically verify that a response they received is the genuine,
byte-for-byte output served by a named upstream endpoint for their own request —
**without having to trust the relay that sat in the middle**.

A relay component running inside a Trusted Execution Environment (TEE) observes
the TLS-terminated exchange with the upstream, signs a compact statement that
binds the routing facts and the request/response content together, and emits
hardware attestation proving that the signing key belongs to a known, auditable
enclave image. A verifier holding only its own request bytes and the received
response bytes can independently check every claim offline.

This document specifies the wire formats, the canonical signing statement, and
the verification procedure normatively, so that independent implementations can
interoperate. It deliberately specifies **integrity and authenticity, not
confidentiality** (§8).

## 1. Conventions and Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD",
"SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be
interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when,
they appear in all capitals.

Roles are named after the RATS architecture (RFC 9334):

| Role | This protocol |
|------|---------------|
| **Attester** | The TEE-resident egress component that observes the upstream exchange and produces Evidence (attestation document) and a signed Exchange Statement. |
| **Verifier** / **Relying Party** | The end user's client, which appraises Evidence and the Statement. In v1 these two RATS roles are co-located in the client. |
| **Endorser** | The TEE manufacturer whose root of trust signs the attestation certificate chain (v1: AWS Nitro root). |
| **Reference Value Provider** | The publisher of the expected enclave measurement (PCR0) derived from a reproducible build of the public Attester source. |

Other terms:

- **Exchange Statement** (or *Statement*): the canonical byte string defined in §5 that the Attester signs.
- **Evidence**: the TEE attestation document (§6) binding the Statement-signing public key to a hardware-rooted measurement.
- **Reference Value**: the expected enclave measurement (PCR0) a Verifier compares against.
- **Octet**: an 8-bit byte. All lengths are in octets unless stated otherwise.

## 2. Protocol Overview

Verification rests on two independent cryptographic layers that the Verifier
checks together:

1. **Statement layer (application).** The Attester signs an Exchange Statement
   (§5) with an Ed25519 key generated inside the TEE. The Statement binds the
   upstream routing facts (host, path, method, status, content-type) to the
   SHA-256 digests of the request and response bodies.

2. **Evidence layer (hardware).** The Attester emits a TEE attestation document
   (§6) that (a) is signed by a certificate chain rooted in the TEE
   manufacturer's pinned root, and (b) carries, in an attested field, the public
   key of the Statement-signing Ed25519 key and a measurement (PCR0) of the
   enclave image.

The trust argument is transitive: hardware root → attested enclave measurement →
attested Ed25519 public key → signed Statement → request/response digests the
Verifier recomputes from bytes it already holds. No step requires trusting the
relay operator.

```
 AWS Nitro root  ──signs──▶  enclave cert chain
        │
        ▼  (Evidence, §6)
 PCR0 == Reference Value   AND   attested public_key == proof.public_key
        │
        ▼  (Statement layer, §5)
 Ed25519.verify(public_key, statement, signature) == true
        │
        ▼
 SHA-256(my request bytes)  == request-body-sha256
 SHA-256(received bytes)     == response-body-sha256
```

## 3. Cryptographic Primitives

A v1 implementation:

- MUST use **SHA-256** (FIPS 180-4) for request- and response-body digests.
- MUST use **Ed25519** (RFC 8032) for the Statement signature.
- MUST verify Evidence according to the TEE profile in effect. The v1 profile
  (§6) uses **COSE_Sign1** (RFC 9052) with **ECDSA P-384 / SHA-384 (ES384)** and
  an X.509 (RFC 5280) chain.

Digest and signature values are encoded as specified per field in §5 and §7.
Algorithm identifiers are carried in the wire envelope (§7) and bound by the
signing domain string (§9); a Verifier MUST NOT accept an algorithm it does not
recognize.

## 4. Scope of the Guarantee

This protocol answers exactly the questions in the table below. §8 states the
threat model in full.

| User concern | Mechanism |
|---|---|
| The response is the upstream's verbatim output, unaltered | `response-body-sha256` |
| It was sent to the named **upstream endpoint**, for the model I asked for | `upstream-host` + `upstream-path` (signed) + model echoed in the verified response body; v3: `response-model` (§5.5) |
| (v3) The answer text is the upstream's text, even if other parts of the response were changed | `response-text-sha256` (§5.5) |
| The response answers **my** request, unmodified | `request-body-sha256` |
| (v5, v6) A field I set in my request reached the upstream as I set it, even if the relay rewrote other parts of the request | `request-field-value` (§5.7) |
| It is fresh, not a replayed old response | `nonce` bound into Evidence + short-lived attestation certificate |
| (Not provided) Confidentiality of prompt/response | Out of scope; the proof carries digests only |

## 5. The Exchange Statement (Normative)

### 5.1 Canonical byte layout

The `tee-exchange-v2` Exchange Statement is a UTF-8 octet string of exactly nine lines (v3 adds four, §5.5; v4 three more, §5.6; v5 and v6 two more for every request rule, §5.7), each line —
**including the first (domain) line and the last** — terminated by a single LF
(`0x0A`). There is no other whitespace, no CR, and no trailing octet after the
final LF.

```
tee-exchange-v2\n
nonce=<nonce>\n
upstream-host=<host>\n
upstream-path=<path>\n
http-method=<method>\n
http-status=<status>\n
resp-content-type=<content-type>\n
request-body-sha256=<reqhash>\n
response-body-sha256=<resphash>\n
```

ABNF (RFC 5234), where `LF = %x0A`:

```
statement   = domain LF
              "nonce="                nonce          LF
              "upstream-host="        host           LF
              "upstream-path="        path           LF
              "http-method="          method         LF
              "http-status="          status         LF
              "resp-content-type="    content-type   LF
              "request-body-sha256="  hexdigest      LF
              "response-body-sha256=" hexdigest      LF
domain      = "tee-exchange-v2"
nonce       = 1*(base64-char)          ; RFC 4648 §4 alphabet incl. '=' padding
host        = 1*(%x21-7E)              ; no CR/LF/SP
path        = 1*(%x21-7E)
method      = 1*(%x41-5A)              ; uppercase A-Z
status      = 3DIGIT
content-type = 1*(%x20-7E)             ; may contain '=' and ';'
hexdigest   = 64(HEXDIG-lower)         ; SHA-256, lowercase hex
```

The first line is the bare domain constant `tee-exchange-v2`; it is NOT a
`label=value` pair. All subsequent lines are `label=value` pairs.

### 5.2 Field normalization (Normative)

The Attester MUST derive each value as follows; a Verifier reconstructing the
Statement (§8.1) MUST apply the identical transforms before comparison.

| Field | Source | Normalization |
|---|---|---|
| `nonce` | Per-exchange nonce | base64 (RFC 4648 §4, with `=` padding). The **same octets** MUST appear in the Evidence nonce field (§6). |
| `upstream-host` | The host the Attester actually connected to and validated the upstream certificate against | Lowercased (ASCII). |
| `upstream-path` | Request path | The substring **before the first `?`** (query string removed). |
| `http-method` | Request method | Uppercased (ASCII). |
| `http-status` | Upstream response status | Decimal, no leading zeros. |
| `resp-content-type` | Upstream `Content-Type` response header | **Verbatim**, including any `; charset=…` parameter. |
| `request-body-sha256` | Request body octets | `SHA-256`, lowercase hex. No canonicalization of the body. |
| `response-body-sha256` | Response body octets | `SHA-256`, lowercase hex. No canonicalization of the body. |

Bodies are treated as **opaque octet strings**: the digest is taken over the
exact bytes the user sent and the exact bytes the user received. There is no
JSON/headers/transfer canonicalization, by design — the Verifier already holds
those exact octets.

### 5.3 Parsing and injection safety (Normative)

- A parser MUST split each `label=value` line at the **first** `=` octet only.
  This keeps values that themselves contain `=` (e.g.
  `resp-content-type=text/event-stream; charset=utf-8`) intact.
- No reconstructible field (`nonce`, `upstream-host`, `upstream-path`,
  `http-method`, `http-status`, `resp-content-type`) may contain CR (`0x0D`) or
  LF (`0x0A`). An Attester MUST reject an inbound request or upstream response
  whose to-be-signed fields contain CR or LF, and MUST NOT emit a Statement for
  it. (This is what makes the LF-delimited layout unambiguous.)
- A Verifier MUST treat any v2 Statement that does not parse as exactly nine
  LF-terminated lines in the order of §5.1 as a verification failure.

> Note: in a future major version the canonical layout MAY be replaced by a
> length-prefixed or deterministic-CBOR encoding to remove the textual
> delimiter constraint entirely; see §9. v1 implementations MUST use the textual
> layout above.

### 5.4 Fields intentionally NOT signed (Normative)

A v1 Statement MUST NOT include, and a Verifier MUST NOT expect:

- **Request or response headers** (other than the response Content-Type, which
  is signed). Headers are relay metadata the user has no reference value for.
- **The query string** of the request path (removed per §5.2).
- **Injected `Authorization` / API-key material.** These MUST always be excluded.
- **Any Attester-asserted wall-clock timestamp.** Freshness derives solely from
  the Evidence nonce and certificate validity (§6), never from a self-asserted
  time.
- **The upstream dial IP / `host:port`.** Only the validated host **name** is
  signed.

§8.3 states the residual risk these exclusions accept.

### 5.5 Version 3: model and answer text (Normative)

A v3 Statement lets a Verifier check the model and the answer text even when a relay
changed other parts of the response (for example identifiers), which makes
`response-body-sha256` unusable for that response.

**Layout.** The domain is `tee-exchange-v3`. The first nine lines are the §5.1 lines
with that domain; four lines follow, each LF-terminated:

```
model-rule=<rule or empty>\n
response-model=<model or empty>\n
text-rule=<rule or empty>\n
response-text-sha256=<hexdigest or empty>\n
```

A Verifier MUST treat a v3 Statement that does not parse as exactly thirteen
LF-terminated lines in this order as a verification failure.

**Response body.** In v3 the Attester decodes the upstream `Content-Encoding`
(`gzip`, `deflate` as zlib, `br`, `zstd`; `identity` or absent = none) and
`response-body-sha256` is the SHA-256 of the **decoded** body — the octets the
user receives. Any other coding, or a list of codings, fails the exchange. The
Attester forwards the decoded octets and does not forward `Content-Encoding` or
`Content-Length`, and forwards decoded octets as soon as they are decoded (a
streamed response is not held back). Decoder memory is bounded: a zstd window
above 8 MiB (RFC 9659) and large-window brotli are rejected.

**Rules.** The relay supplies at most one model rule and one text rule per
request. The Attester applies them to the decoded body and signs each rule
verbatim next to its result, so the Verifier can see which rule produced a value.

```
rule      = *condition pointer           ; every octet %x21-7E, at most 256 octets
condition = "[" pointer "=" literal "]"
pointer   = 1*( "/" token )              ; RFC 6901 JSON Pointer without "[", "]", "="
literal   = 1*( %x21-7E except "[" and "]" )
```

A rule matches an event whose JSON payload holds, at every condition pointer, a
string equal to the condition's literal; the matched value is the string at
`pointer`. Pointer tokens unescape `~1` then `~0`; array indices are decimal
without leading zeros. A rule that does not follow the grammar is treated as
absent and signed as the empty string.

**Extraction.** Only a body whose `Content-Type` media type is `text/event-stream`
is read:

- Lines end at LF; one CR immediately before the LF is removed. The `data` field
  values of one event are joined with LF; an empty line ends the event; comment
  lines (`:`) and other fields are ignored; an event still open when the body ends
  is dropped (WHATWG server-sent events).
- A payload whose first octet is not `{` is skipped. A payload starting with `{`
  MUST be valid UTF-8 JSON (RFC 8259) with no unpaired surrogate escape, no number
  outside the finite IEEE 754 double range (an underflow to zero is accepted), and
  at most 127 levels of nested objects and arrays (the outermost object is level
  1); no line or event may exceed 1 MiB. Otherwise extraction fails and both
  results are empty.
- `response-model` is the first value the model rule matches. It MUST be 1-128
  octets of `%x21-7E`, otherwise it is empty.
- `response-text-sha256` is the SHA-256 of the UTF-8 concatenation of every value
  the text rule matches, in order (no match = the digest of the empty string). It
  is empty when there is no text rule.

When the body is not `text/event-stream`, or there is no rule, the rule lines are
signed as supplied and both results are empty. Every v3 value is CR/LF-free by
construction.

### 5.6 Version 4: one turn on a WebSocket connection (Normative)

A v4 Statement covers one **turn** on a WebSocket connection (RFC 6455) that the
relay may use for many: one request message, then the upstream's answer to it. The
Attester terminates TLS and makes the handshake request itself, so the signed host
and path are the ones the connection was opened to. The relay is the WebSocket
client; the Attester reads both directions and signs each turn on its own, with the
nonce the relay announced for it.

**Layout.** The domain is `tee-exchange-v4`. The next twelve lines are those of §5.5;
three lines follow, each LF-terminated:

```
message-rule=<rule>\n
context-rule=<rule>\n
request-context=<value or empty>\n
```

A Verifier MUST treat a v4 Statement that does not parse as exactly sixteen
LF-terminated lines in this order as a verification failure.

- `http-method`, `http-status` and `resp-content-type` are those of the handshake:
  `GET`, `101`, and usually empty.
- `request-body-sha256` is the SHA-256 of the request message's payload, unmasked and
  decompressed (RFC 7692).
- `response-body-sha256` is the SHA-256 of the answer as server-sent events. Every
  message that belongs to the answer becomes, in order,
  `"event: " type LF "data: " payload LF LF`. These are the octets the user receives.
  A payload with a CR or LF outside a JSON string escape has no such form; the turn is
  not signed.
- §5.5 extraction applies to those octets as `text/event-stream`.

**Rules.** The relay supplies both when it opens the connection:

```
message-rule = "event=/" name ";send=" types [ ";skip=" types ] ";end=" types
context-rule = "/" name
types        = type *( "," type )     ; in "send" and "skip" a type may end in ".*": any with that start
name, type   = 1*( ALPHA / DIGIT / "_" / "-" / "." )
```

- `event` names the top-level member that holds a message's type. A message whose type
  `send` covers and `skip` does not belongs to the answer; other messages (quota or timing
  notices) do not, and are not signed. The rule is signed, so a Verifier sees what it leaves
  out.
- `end` lists the types that end an answer. A turn without one is not signed.
- `context-rule` names the top-level member of the request that says which earlier answer
  it goes on from. `request-context` is its value, 1-128 octets of `%x21-7E`, or empty when
  the request does not have the member, that is, carries everything itself. A non-empty
  value means that the upstream already held the earlier part of the conversation; this
  Statement covers only what the turn added, and that part is covered by the proofs of the
  turns that made it.

**What is not signed.** Once any of this fails, the Attester signs nothing more on the
connection, while octets continue to flow: a message outside a turn, a second request
in one turn, an answer before its request, a message that is not a JSON object, a type
or context member given twice, a frame that violates RFC 6455 or RFC 7692, or an answer
above 64 MiB.

### 5.7 Versions 5 and 6: request fields (Normative)

A relay that rewrites the request before it reaches the upstream leaves the user with a
`request-body-sha256` that matches nothing the user holds. A v5 Statement is a v3
Statement, and a v6 Statement a v4 Statement, that also states what the Attester read
at given places in the request it sent: a field the user set can then be compared with
the value that went out.

**Layout.** The domain is `tee-exchange-v5` followed by the twelve lines of §5.5, or
`tee-exchange-v6` followed by the fifteen lines of §5.6. Two lines follow for every
request rule, in the order the relay gave the rules, each LF-terminated:

```
request-field-rule=<rule>\n
request-field-value=<value>\n
```

There are 1 to 16 rules and none appears twice. A Verifier MUST treat a Statement with
any other number of lines, or with a rule or value outside the grammar below, as a
verification failure. Rules and values hold no CR or LF.

**Rules.** The relay supplies them with the request (v6: when it opens the connection;
they apply to the request message of every turn):

```
rule  = 1*( "/" token )        ; RFC 6901 JSON Pointer; every octet %x21-7E, at most 256 octets
token = *char                  ; "~0" stands for "~" and "~1" for "/"; no other "~"
```

In an object a token names a member. In an array a token that is an index (`0`, or
digits that do not start with `0`) names that element, and the token `*` names every
element: the rule then gives the last element in which the rest of the rule leads to
a value.

**Reading.** The Attester reads the request body the way the upstream does: it undoes
the coding named by the `Content-Encoding` header the request goes out with (gzip,
deflate, br or zstd), accepts at most 64 MiB of decoded content, and parses that as one
JSON document. `request-body-sha256` remains the digest of the octets on the wire. For
v6 the body is the payload of the turn's request message.

**Values.** What a rule finds is written as exactly one of:

| Value | Meaning |
|---|---|
| `absent` | the rule leads to nothing: the request does not have the field |
| `null`, `true`, `false` | the JSON literal |
| `number:<text>` | a number: an integer that fits 64 bits in base 10, any other number as the shortest decimal form of the IEEE 754 double it was read as |
| `string:<text>` | a string of at most 128 octets, each `%x20-7E` |
| `string-sha256:<hex>` | any other string, as the lowercase hex SHA-256 of its UTF-8 octets |
| `object`, `array` | a container; what it holds is not stated |
| `ambiguous` | a member on the rule's way appears twice in one object; JSON readers differ in which one they take, so the Attester does not choose |
| `unreadable` | the body could not be read: more than one `Content-Encoding` or one outside the four, a broken coding, more than 64 MiB, not a JSON document, or a value on a rule's way that the parser refuses. Every rule of the Statement then has this value |

A value no rule leads to is checked for JSON syntax only.

**What it states.** A value is what the request that left the Attester held at that
place. It says nothing about how the upstream acted on it, and nothing about places no
rule names. The rules are signed, so a Verifier sees which places were read.

## 6. Attestation Evidence

Evidence is the TEE attestation that binds the Statement-signing key to attested
hardware. The verification procedure (§8.3) is **profile-independent**; the
concrete envelope, signature algorithm, and root of trust are supplied by an
**Evidence profile**. v1 defines exactly one profile, **`nitro`** (§6.2); the
in-effect profile is identified out of band (by the deployment's published
Reference Value and pinned root). A Verifier MUST reject Evidence whose profile it
does not implement (§9).

### 6.1 Profile-independent requirements (Normative)

Every Evidence profile MUST let a Verifier establish, by checking the Evidence,
all of:

- **Manufacturer-rooted authenticity.** The Evidence is signed by a chain (or
  equivalent) terminating in a **root of trust the Verifier pins out of band** (the
  TEE manufacturer's root), such that only that manufacturer's genuine attestation
  service could have produced it.
- **An enclave measurement.** A profile-defined measurement of the loaded image
  (the Reference Value compared in §8.5) — e.g. a PCR, an MRENCLAVE/MRTD, or an EAT
  measurement claim.
- **The attested Statement public key.** The Ed25519 public key of §5, in an
  attested field, so §8.3 step 6 can bind the application signature to the hardware.
- **The nonce.** The per-exchange nonce octets (§5/§7), in an attested field, for
  the freshness binding of §8.4.
- **Freshness of the Evidence itself.** A profile-defined liveness mechanism (e.g.
  a short-lived certificate window, or a fresh-nonce challenge) bounding how old the
  Evidence may be.

A profile MUST define exactly how each is encoded and verified, and MUST fail
closed: any element absent, malformed, or unverifiable is a verification failure.
A hardened decoder SHOULD bound nesting depth, item counts, and string lengths
against malicious Evidence regardless of profile.

### 6.2 The `nitro` profile (Normative for v1)

The `nitro` Evidence is an AWS Nitro Enclaves attestation document: a CBOR (RFC 8949)
`COSE_Sign1` structure (RFC 9052) — a 4-element array
`[protected, unprotected, payload, signature]`. The `payload` is a CBOR map
containing at least:

| Key | Meaning |
|---|---|
| `certificate` | DER leaf certificate (the enclave's ephemeral attestation cert). |
| `cabundle` | Array of DER certificates from root to intermediate. |
| `pcrs` | Map of PCR index → measurement octets. **PCR0** (SHA-384, 48 octets) is the enclave image measurement. |
| `public_key` | The **Ed25519 public key** (SPKI) of the Statement-signing key (§5). |
| `nonce` | The per-exchange nonce octets; MUST equal the `nonce` carried in the proof (§7) and Statement (§5). |
| `user_data` | OPTIONAL application data. Not used for binding in v1. |

A Verifier appraising `nitro` Evidence MUST check **all** of:

1. **Envelope.** `payload` decodes to a CBOR map; `certificate`, each `cabundle`
   entry, `pcrs[0]`, and `public_key` are present and well-typed.
2. **COSE signature.** Reconstruct the COSE `Sig_structure`
   `["Signature1", protected, h'' , payload]` (empty external_aad) and verify it
   under the leaf certificate's public key using **ES384** (ECDSA P-384 over
   SHA-384, IEEE P1363 signature encoding).
3. **Certificate chain.** Each certificate in `cabundle` (root → … →
   intermediate) followed by the leaf forms a valid signature chain
   (`chain[i]` is signed by `chain[i-1]`).
4. **Pinned root.** The chain's root is self-signed AND its SHA-256 fingerprint
   equals the pinned manufacturer root. For the `nitro` profile the pinned AWS
   Nitro root (G1) fingerprint is:
   `64:1A:03:21:A3:E2:44:EF:E4:56:46:31:95:D6:06:31:7E:D7:CD:CC:3C:17:56:E0:98:93:F3:C6:8F:79:BB:5B`.
5. **Validity window (freshness).** Every certificate in the chain is within its
   `notBefore`/`notAfter` window at verification time. The leaf is short-lived
   (hour-scale); an expired leaf indicates stale Evidence. A Verifier MUST treat
   an out-of-window certificate as a freshness failure. Authenticity of an
   already-verified Statement is unaffected, so a Verifier MAY surface expiry as
   a soft warning distinct from a signature failure.

On success the Verifier obtains, **attested**, the values `public_key`, `pcr0`,
and `nonce`, which feed §8.

A hardened decoder SHOULD bound CBOR nesting depth, container item counts, and
string lengths against malicious Evidence.

### 6.3 Defining a new Evidence profile (Normative for profiles)

To extend Proof-of-Observation to another TEE, a new profile MUST specify, against
the §6.1 requirements:

1. the **Evidence envelope** format and how it is parsed;
2. the **signature algorithm** and how the manufacturer-rooted chain (or
   equivalent) is verified;
3. the **root of trust** and how a Verifier pins it;
4. where the **measurement**, the **attested Statement public key**, and the
   **nonce** live, and how each is extracted;
5. the **freshness** mechanism (§6.1) and any validity window;
6. a stable **profile identifier** and how it is signalled (§9), plus published
   test vectors (§11).

The verification procedure (§8) is otherwise unchanged across profiles: only the
§8.3 step-5 appraisal and the §8.5 Reference Value are profile-specific; the
Statement check (§8.1), the content bindings (§8.2), and the key/nonce bindings
are profile-independent.

> *Non-normative sketch — a future `tdx` / EAT profile.* An Intel TDX or AMD
> SEV-SNP deployment would carry Evidence as an EAT (RFC 9711) or vendor quote: the
> manufacturer root becomes the Intel/AMD attestation root (verified via that
> vendor's quote verification, e.g. DCAP), the measurement becomes the
> MRTD/MRENCLAVE / report measurement, and the Statement public key and nonce are
> carried in attested claims (an EAT `nonce` claim plus an application claim). Such
> a profile is not defined in v1; it is shown only to demonstrate that §6.1 is
> TEE-neutral.

## 7. Proof Wire Format (Normative)

The proof is delivered to the Verifier out of band (e.g. alongside or after the
response stream) as a JSON object:

```json
{
  "v": 2,
  "alg": "ed25519",
  "public_key": "<base64 SPKI of the Ed25519 signing key>",
  "nonce": "<base64>",
  "upstream_host": "api.example.com",
  "upstream_path": "/v1/messages",
  "http_method": "POST",
  "http_status": 200,
  "resp_content_type": "text/event-stream",
  "request_body_sha256": "<lowercase hex>",
  "response_body_sha256": "<lowercase hex>",
  "signature": "<base64 Ed25519 signature over the §5 Statement>",
  "attestation": "<base64 COSE_Sign1 Evidence, §6>",
  "pcr0": "<lowercase hex; advisory copy, see §8.4>"
}
```

- `v` is `2` for a `tee-exchange-v2` Statement, `3` for `tee-exchange-v3`, and so on up
  to `6` for `tee-exchange-v6`. A Verifier MUST reject envelopes whose `v` it does not
  implement.
- A v3 envelope additionally carries `model_rule`, `response_model`, `text_rule`
  and `response_text_sha256` (each possibly empty) as reconstruction inputs for the
  §5.5 lines. A v4 envelope carries those and `message_rule`, `context_rule` and
  `request_context`. A v5 envelope is a v3 envelope, and a v6 envelope a v4 envelope,
  with `request_fields`: an array of `{"rule": "...", "value": "..."}` objects in the
  order of the §5.7 lines.
- The fields `nonce`, `upstream_host`, `upstream_path`, `http_method`,
  `http_status`, `resp_content_type`, `request_body_sha256`,
  `response_body_sha256` are the **reconstruction inputs** for the §5 Statement,
  carried verbatim. The Verifier reassembles the Statement octets from these
  values (applying §5.2/§5.3) — it does NOT trust them until the signature
  verifies.
- `pcr0` in the envelope is advisory only; the authoritative PCR0 is the one
  extracted from verified Evidence (§6), not this field.

## 8. Verification Procedure (Normative)

A conforming Verifier holds: its own **request body octets**, the **received
response body octets**, the proof (§7), and a trusted **Reference Value** (§8.5).
It MUST perform all of the following and fail closed on any failure.

### 8.1 Reconstruct and verify the Statement

1. Reassemble the §5.1 octet string from the §7 reconstruction inputs, applying
   the normalization of §5.2 and the parsing constraints of §5.3.
2. Verify `Ed25519.verify(public_key, statement, signature)` is true, where
   `public_key` is `proof.public_key`. On failure → **fail**.

After this step the routing facts (`upstream_host`, `upstream_path`,
`http_method`, `http_status`, `resp_content_type`) are trusted as signed and MAY
be displayed to the user.

### 8.2 Verify the content bindings

3. `SHA-256(my request body octets)` MUST equal `request-body-sha256`.
4. `SHA-256(received upstream response body octets)` MUST equal
   `response-body-sha256`.

Either mismatch → **fail** (the proof does not correspond to this exchange).
For v3, `response-body-sha256` covers the decoded body (§5.5). A relay that changes
the response (for example identifiers) makes step 4 fail; §8.7 can still verify the
model and the answer text.

For a Wokey SSE capture, an untrusted relay MAY insert one or more exact
transport-only records before the first upstream response octet or between
complete upstream SSE records:

```text
: wokey-transport-keepalive-v1\n\n
```

A Verifier MAY remove copies of that exact byte sequence only at byte offset
zero or immediately after an LF/LF or CRLF/CRLF SSE record boundary, but MUST
accept the complete removal only when the resulting candidate's SHA-256 equals
the signed `response-body-sha256`. It MUST first test the unmodified body and
MUST NOT remove near matches, generic comments, whitespace, or a matching byte
sequence inside an SSE record. These relay keepalives are outside the Attester
and Exchange Statement; every upstream response octet remains covered by the
signed hash. If a genuine upstream record uses this reserved exact marker, the
hash gate fails closed rather than accepting altered response bytes.

### 8.3 Verify Evidence and the key binding

5. Appraise `proof.attestation` per §6 (all checks). On failure → **fail**.
6. The attested `public_key` from Evidence MUST equal `proof.public_key` used in
   step 2. This is the binding that ties the application signature to attested
   hardware. On mismatch → **fail**.

### 8.4 Verify freshness

7. The attested `nonce` from Evidence MUST equal `proof.nonce` (and hence the
   `nonce` line verified in the Statement). On mismatch → **fail**.
8. Evidence certificate validity (§6 step 5) gates freshness as specified there.

### 8.5 Verify the enclave measurement against a Reference Value

9. The attested `pcr0` MUST equal a Reference Value the Verifier trusts. The
   Reference Value is the PCR0 produced by a reproducible build of the **public
   Attester source** at a published release. A Verifier SHOULD obtain it from the
   reproducible-build procedure (independently reproducible by the Verifier or a
   third party) rather than from the relay. On mismatch → **fail**.

### 8.6 Model attribution (informative)

For v2, the model is read from the **already-verified** response body (host+path
are signed and the response is integrity-bound, so the response's self-reported
model is authoritative only when §8.2 step 4 passes). v3 signs it explicitly
(§5.5, §8.7).

### 8.7 Verify the v3 model and answer text

For a v3 proof, after §8.1:

10. The Verifier MUST hold its own table of accepted rules keyed by signed
    `upstream-host` and `upstream-path`, and MUST require `model-rule` and
    `text-rule` to equal the accepted rules exactly. Otherwise the model and answer
    text are **not checked** (a relay could otherwise choose a misleading field);
    the Verifier reports that and does not fail the other checks because of it.
11. Apply §5.5 extraction with those rules to the received response body. A
    non-empty `response-model` is verified iff it equals the extracted model; a
    non-empty `response-text-sha256` is verified iff it equals the extracted digest.
    Empty values are reported as not covered.

A Verifier MAY report "model and answer text verified" when §8.1, §8.3-§8.5 and
both checks of this section pass, even if §8.2 step 4 fails; it MUST then state
that the full response body differs from the signed one.

### 8.8 Verify the scope of a v4 turn

For a v4 proof, after §8.1, §8.7 applies with the answer read as `text/event-stream`,
and:

12. The Verifier MUST hold its own table of accepted `message-rule` and `context-rule`
    values keyed by signed `upstream-host` and `upstream-path`, and MUST require both to
    equal the accepted rules exactly. On mismatch → **fail**: a relay could otherwise
    choose a rule that leaves out part of the answer, and §8.2 step 4 would still pass.
13. A Verifier SHOULD report a non-empty `request-context`. The user can match it with the
    answer it names: that answer's own identifier, in the response with its own proof.

### 8.9 Verify the request fields of a v5 or v6 proof

A v5 proof is verified as a v3 proof and a v6 proof as a v4 proof (§8.1 to §8.8), with
the §5.7 lines in the reconstructed Statement, and:

14. Before §8.1, the Verifier MUST check that `request_fields` holds 1 to 16 entries, no
    rule twice, each rule and value within the §5.7 grammar. Otherwise → **fail**.
15. The Verifier MUST hold its own table of accepted request rules keyed by signed
    `upstream-host` and `upstream-path`, and MUST NOT report the value of a rule that is
    not in it as verified: a relay could otherwise point a rule at a place that means
    something else. Each rule is accepted on its own, since a rule names one place
    whatever other rules the Statement holds. When no rule is accepted the Verifier
    SHOULD report "not checked" rather than fail.
16. An accepted rule whose value is `unreadable` or `ambiguous` → **fail**: what the
    upstream acted on cannot be told, and it MUST NOT be reported as `absent`.
17. The Verifier does not recompute the values: the user does not hold the request the
    Attester sent. It reports them, so that the user can compare them with what they
    set. These checks do not depend on §8.2: they hold when the relay rewrote the request
    or the response.

## 9. Versioning and Crypto Agility

- The signing **domain string** (`tee-exchange-v2` to `-v6`) is the version and
  cross-protocol separator: it is the first line of every Statement, so a
  signature for one domain can never validate under another. Any change to the
  Statement layout, field set, normalization, or signature algorithm MUST change
  the domain string and the wire `v`.
- A Verifier MUST reject a domain string, `v`, `alg`, or Evidence profile it does
  not implement, rather than attempting a best-effort interpretation.
- Future versions MAY: add fields (e.g. token/usage accounting), replace the
  textual layout (§5) with deterministic CBOR, or add TEE profiles (§6) beyond
  `nitro`. Such changes are major-version changes under the rule above.

## 10. Security Considerations

### 10.1 What this protocol proves

For an exchange whose proof verifies under §8, the Verifier has cryptographic
assurance that:

- The response body is the **verbatim, unaltered** output returned over a TLS
  session the Attester established **to the named `upstream_host`** (whose
  certificate the Attester validated), for the request whose body hashes to the
  signed `request-body-sha256`. The Attester itself fills in the HTTP `Host` with that
  name, so a server that holds many cannot be asked for another.
- The signing key is bound to an enclave whose image measurement (PCR0) matches a
  reproducible build of public source — i.e. the relay operator could not
  substitute arbitrary code in the signing path without changing PCR0 and
  failing §8.5.
- The Evidence is fresh (nonce-bound, short-lived certificate), so the proof is
  not a replay of an unrelated prior exchange.

### 10.2 What this protocol does NOT prove

- **Confidentiality.** The proof carries digests, not plaintext, but the protocol
  makes **no confidentiality claim** about the prompt or response: a relay /
  parent instance may transiently handle plaintext. Users requiring
  confidentiality must obtain it by other means.
- **Public verifiability of content.** Because bodies are committed as digests,
  only a party that already holds the plaintext (normally the requesting client)
  can verify the body bindings (§8.2). A third party can verify the Statement
  signature and Evidence, but cannot confirm the digests correspond to any
  particular content. This protocol is **counterparty-verifiable, not
  publicly-verifiable** with respect to content.
- **Anything about traffic that carried no proof.** A response without a
  verifying proof is simply unattested; see §10.5.

### 10.3 Residual risks accepted in v1

Because headers and the request query string are unsigned (§5.4), a malicious
relay could in principle alter request-side feature toggles (e.g. a
`feature-flag` header or a `?beta=` query parameter) and thereby nudge upstream
behavior. It cannot, however, alter the **model** (carried in the signed request
body), the **endpoint resource** (`upstream_host` + `upstream_path` are signed),
the **prompt** (request body digest), or the **response** (response body digest).
v1 judges this residual acceptable. Implementations that need query-string or
header binding MUST define a new version (§9).

### 10.4 Canonicalization robustness

The textual Statement layout depends on the CR/LF exclusion of §5.3 for
unambiguous parsing; an Attester that fails to enforce that exclusion could emit
an ambiguous Statement (e.g. via a crafted `resp-content-type`). Implementations
MUST enforce §5.3. A future version SHOULD migrate to a length-prefixed or
deterministic-CBOR encoding to remove this dependency structurally.

### 10.5 Coverage and selective attestation

This protocol attests **individual exchanges**. It does not, by itself, prove
that *all* of a user's traffic was attested: a relay could serve verifying proofs
for some exchanges and route others through an unattested path. Deployments that
need a whole-account or whole-endpoint coverage guarantee MUST layer an
additional mechanism (e.g. a coverage commitment or transparency log) on top of
this protocol; such a mechanism is out of scope for v1.

### 10.6 Trust in the Reference Value

The §8.5 measurement check is only as strong as the Verifier's trust in the
Reference Value. A Reference Value asserted by a single party reduces to trusting
that party. Deployments SHOULD make the Reference Value independently reproducible
(reproducible build of the public Attester source) and SHOULD work toward
multi-party or transparency-log-backed publication so that the measurement does
not rest on a single publisher.

### 10.7 Trust assumptions (what a Verifier trusts instead of the relay)

This protocol does not eliminate trust; it **relocates** it from the relay
operator to a small, public, hardware-rooted base. A Verifier that accepts a
proof is trusting, in the relay's place:

- **The TEE manufacturer's root and attestation service.** Evidence is only as
  sound as the pinned root (§6 step 4) and the manufacturer's attestation signing.
  A manufacturer that is compromised — or compelled — to issue Evidence for an
  image it did not actually run could forge attestation. A deployment reduces this
  single-vendor dependence by supporting multiple, independently-rooted TEE
  profiles (§9), so that no one manufacturer is a sole point of trust.
- **The integrity of the TEE itself.** A break of the TEE's isolation or
  measurement (side-channel key extraction, a measurement-spoofing flaw) would let
  an attacker sign arbitrary Statements under a valid PCR0. This protocol inherits
  the security of the underlying TEE; it does not strengthen it.
- **The benign-ness of the measured source.** Reproducible build (§8.5) proves the
  running image equals *public source* — not that the source is free of a subtle
  backdoor. The Attester is therefore kept deliberately small and is intended to
  be independently audited; the guarantee is "the running code is exactly this
  auditable code," not "this code is correct." A minimal TCB and independent audit
  are load-bearing.

These are strictly weaker assumptions than trusting an opaque relay — they are
public, pinnable, reproducible, and auditable, where relay behavior is none of
those — but they are not zero, and an honest deployment states them plainly.

## 11. Conformance

An implementation is a **conforming Verifier** if it performs every MUST in §8
(and §5, §6, §7) and fails closed on any failure.

An implementation is a **conforming Attester** if every Statement it emits
parses per §5 and verifies per §8 against Evidence it emits per §6.

### 11.1 Test vectors

Implementations MUST reproduce the canonical Statement bytes for the published
test vectors. Each vector supplies the §5.2 field inputs plus the request/response
body octets, and the expected Statement (both UTF-8 and as a hex octet dump),
the request-body digest, and the response-body digest. The published vector set
covers at least:

- a basic exchange exercising host lowercasing, query-string removal, method
  uppercasing, and a `content-type` containing `; charset=…`;
- an already-normalized exchange;
- empty request and response bodies;
- non-ASCII (UTF-8) bodies hashed identically on both sides;
- v3 (`cases_v3`): model and text extraction from SSE with mixed CRLF/LF, comments,
  `\u` escapes, non-text deltas and non-JSON `data`; no rules; a non-SSE body; a
  broken JSON event; an unpaired surrogate; an invalid model value with an
  unterminated last event; rules for a second event format; and the JSON limits
  (127 levels and an underflowing number accepted, 128 levels and an overflowing
  number rejected);
- v4 (`cases_v4`): a turn that goes on from an earlier answer, with a message that does
  not belong to the answer and one that `skip` leaves out; and a request that carries everything, answered by an error;
- v5 (`cases_v5`): a field given at the top level and on array elements (the last one
  counts), fields that are absent and a number; the same body under `Content-Encoding:
  gzip`; a member given twice; a body that is not JSON; and containers, literals and
  strings that are written as a digest;
- v6 (`cases_v6`): a turn whose request message is read by request rules.

For v5 and v6 the vectors state the expected `request_fields`. An Attester
implementation MUST read exactly these values from the vector's request; a Verifier
implementation reconstructs the Statement from them.

A conforming implementation MUST, for every vector, produce a Statement whose
octets equal the vector's expected octets exactly, and digests equal to the
expected digests.

## 12. References

Normative:

- BCP 14 — RFC 2119, RFC 8174 (requirement keywords)
- RFC 8032 — Ed25519
- FIPS 180-4 — SHA-256, SHA-384
- RFC 9052 — COSE_Sign1
- RFC 8949 — CBOR
- RFC 5280 — X.509 / PKIX
- RFC 5234 — ABNF
- RFC 4648 — Base64 / Base16 (hex)

Informative:

- RFC 9334 — RATS architecture (role model used in §1)
- RFC 9711 — Entity Attestation Token (EAT) — candidate Evidence envelope for a
  future TEE-neutral profile (§6, §9)
- AWS Nitro Enclaves attestation document specification

## Appendix A. Related Work (Informative)

Proof-of-Observation occupies the space of **verifiable provenance for data
obtained through an intermediary**, alongside several other approaches with
different trust and capability trade-offs.

- **TLS attestation via MPC — TLSNotary, DECO.** A notary co-runs the client's
  TLS session under secure multi-party computation, so neither party alone can
  forge the transcript, yielding a proof that a TLS server returned certain bytes.
  These need no special hardware but add MPC round-trips and require the notary
  online during the session. Proof-of-Observation instead **terminates the
  upstream TLS inside a TEE** and signs the observed exchange — it depends on
  attestation hardware but needs no MPC and no third party online at verification
  time.
- **ZK / web-proof systems — "zkTLS" (Reclaim, zkPass, Pluto, …).** These produce
  zero-knowledge proofs about TLS-fetched data, often enabling *selective
  disclosure* and *public verifiability* of a property of the content.
  Proof-of-Observation is **counterparty-verifiable, not publicly-verifiable**
  with respect to content (§10.2) and offers no selective disclosure; in exchange
  it is a thin signature over digests with no per-statement proving cost, and it
  binds *the verifier's own request* to the response.
- **IETF RATS (RFC 9334) and EAT (RFC 9711).** This protocol *uses* the RATS role
  model (§1) and treats EAT as the candidate envelope for a TEE-neutral Evidence
  profile (§9). RATS standardizes *how attestation is conveyed and appraised*;
  Proof-of-Observation adds the application layer above it — the signed Exchange
  Statement binding routing facts to request/response content — that RATS does not
  itself define.
- **Content provenance — C2PA.** C2PA signs the provenance and edit history of a
  media asset at creation time. Proof-of-Observation signs the *transport
  exchange* (which upstream returned which bytes for which request), not authorship
  of content; the two are complementary — a relay could carry C2PA-signed content
  inside a Proof-of-Observation-attested exchange.

Distinguishing properties of this protocol: (a) the proof binds **the verifier's
own request** to the response, not merely "some bytes from a server"; (b)
verification is a thin offline signature + digest check — no MPC, no ZK proving,
no online third party; (c) the trust base is a **reproducibly measured, publicly
auditable** enclave image (§10.7) rather than a notary or a proving circuit. The
costs are the dependence on attestation hardware and the lack of public
content-verifiability.
