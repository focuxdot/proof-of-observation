# proof-of-observation

> Cryptographic proof that an API response is genuine — verifiable by the end user, **without
> trusting the relay that served it**.

[中文版](README.zh-CN.md)

`proof-of-observation` is a reproducible **AWS Nitro Enclave** that sits at a relay's egress and
turns *"trust me, this response is real"* into something a client can **check for itself**.

```
        you                relay (untrusted)         AWS Nitro Enclave    ───▶  upstream API
         |   request             |                   (measured by PCR0)
         | --------------------> | ---------------->  (1) terminate upstream TLS, verify cert
         |                       |                    (2) stream response + hash (no buffering)
         |  response + tee-proof |                    (3) sign tee-exchange-v2 statement (Ed25519)
         | <-------------------- | <---------------   (4) attest: bind {signing key, PCR0} -> AWS root
         v                                                signing key never leaves the enclave
   verify locally, trusting only AWS's root:
     (1) attestation chains to AWS Nitro root     (3) received bytes hash to the signed statement
     (2) PCR0 == your reproducible build           (4) signing key bound by attestation; nonce fresh
```

## How it works

For each request, the enclave:

1. **terminates the upstream TLS connection inside the enclave** — validating the upstream's
   certificate against a CA bundle compiled into the measured image;
2. **streams the response back while hashing it** — no full-body buffering;
3. **signs a `tee-exchange-v2` field-decomposition statement** (Ed25519) that binds the route
   (host / path / method / status / content-type) and the request & response body hashes. A
   `tee-exchange-v3` statement also decodes the response `Content-Encoding` and signs the model and
   a hash of the answer text, taken by per-request rules that are signed with them, so both stay
   checkable when other parts of the response were changed. A `tee-exchange-v4` statement covers one
   turn on a WebSocket connection that carries many. `tee-exchange-v5` and `-v6` are v3 and v4 with
   fields read from the request the enclave sent (the reasoning effort, say), so a user can compare
   a setting of their own with what reached the upstream after a relay rewrote the request;
4. attaches an **NSM attestation** binding the signing public key and the enclave's **PCR0** to
   the AWS Nitro root.

The signing key is generated at boot and **never leaves the enclave**.

A client — in the browser or a CLI — then verifies, end-to-end and offline:

- the attestation **chains to the AWS Nitro root** (a root *you* pin from AWS's own docs);
- the enclave's **PCR0 matches** a value you reproduced from this source (below);
- the response bytes you received **hash to** what the enclave signed;
- the signing key is **bound** by the attestation, and the **nonce is fresh** (anti-replay).

Pass all checks ⟹ the response provably came from the named upstream and was not altered — even
though the relay itself never had to be trusted.

## What it does *not* guarantee

An **integrity / authenticity** guarantee, **not confidentiality**: the relay still transiently
handles plaintext (it is just never persisted). If your threat model requires the operator to be
unable to *read* the traffic, this does not cover it. See [`docs/TEE.md` §2](docs/TEE.md).

## Why you can trust the PCR0

The whole scheme rests on one thing: the PCR0 a client compares against must be **independently
recomputable from public source** — not a number the operator asserts. The enclave's entire
measured TCB lives in [`enclave/`](enclave); built twice with a pinned toolchain it yields a
**byte-identical** PCR0.

**Canonical PCR0 of the current production release:**

```
7d00cbb4a834a9b4c9c6589291f7861881cb9e464fe265f61012508ec74379b8c83f519172bd6846575e4176bcd0d178
```

This production value corresponds to measured-source revision
`5fb82164ab52da5cf6a974c0b12e5c99f5d51fcc`. On 2027-01-01 it was built twice
without a build cache on an aarch64 host with Docker 29.1.3 and nitro-cli 1.4.5;
both builds produced the value above. This revision adds the tee-exchange-v4
statement for one turn on a WebSocket connection (with spec `#20`, a TLS profile
without ALPN), fills the `Host` header with the verified domain, rejects CR/LF in
ordered header templates, and adds the tee-exchange-v5 and -v6 statements, which
also sign fields the enclave read from the request it sent. The rest of the
measured source, including tee-exchange-v3, the 384-worker pool, the TLS 1.3
ML-DSA signature algorithms, the 100 MiB single-frame request-body limit, the
1860-second measured I/O guards and the Grok profiles, is unchanged from revision
`c6a3f447`. The previous production PCR0s `2f5cbc68…9460fe047` (revision
`c6a3f447`), `2c1d3706…a4d3d824` (revision `4392b83e`),
`0d41dc03…41d77` (revision `0a4b41a9`), `d6c4f4ff…138cc`
(revision `4c90cbd2`), `4643d6b6…22d2a` (revision `da29634a`), `437cbab8…1dec2`
(revision `03fe2a3e`) and `b1ec0580…f880` remain historical. Full procedure:
[`docs/tee-reproducible-build.md`](docs/tee-reproducible-build.md).

**Production status checked on 2027-01-01:** the running enclave measures the canonical value above.

## Specification

The normative, implementation-independent protocol specification is
[**`docs/proof-of-observation-protocol-v1.md`**](docs/proof-of-observation-protocol-v1.md)
— the canonical signing statement, the attestation Evidence profile, the wire format, and the
verification procedure, written with RFC 2119 requirement keywords so that independent
implementations can interoperate. **That document is authoritative**; this README is an overview
and the code is one conforming implementation of it.

## Repository layout

| Path | What |
|---|---|
| [`enclave/`](enclave) | The measured Rust enclave — the trust-critical TCB that PCR0 measures |
| [`verifier/`](verifier) | The proof verifier (TypeScript / JS) + golden test vectors |
| [`docs/proof-of-observation-protocol-v1.md`](docs/proof-of-observation-protocol-v1.md) | **Normative protocol specification** (RFC 2119) |
| [`docs/`](docs) | Architecture, design rationale, the reproducible-build procedure |
| [`docs/tee-verify.html`](docs/tee-verify.html) — [**open live ↗**](https://focuxdot.github.io/proof-of-observation/tee-verify.html) | A self-contained **browser verifier** — paste a response, verify locally |
| [`docs/tee-attestation-demo.html`](docs/tee-attestation-demo.html) — [**open live ↗**](https://focuxdot.github.io/proof-of-observation/tee-attestation-demo.html) | Interactive walkthrough of **how the self-attestation works** |

## Verify a response

A streamed response ends with an SSE comment line `: tee-proof {json}` (SSE clients ignore comments; responses before 2026-11 used `event: tee.proof`, which the verifier still accepts); non-streaming proof mode can be
captured as a `multipart/mixed` body whose first part is the raw response bytes and second
part is the proof. Terminal captures that contain the raw response body followed by the
proof part and closing boundary are accepted too. Slow SSE captures may contain
transport-only `: wokey-transport-keepalive-v1` comments before the first upstream event
or between complete SSE records; the verifier removes only exact boundary records whose
complete removal is proven by the signed response hash. If a saved SSE file had its LF line
endings rewritten to CRLF by the saving tool (PowerShell `>` redirection or Notepad on Windows),
the verifier restores LF only when the restored bytes match the signed response hash, and says
so. Files saved as UTF-16 (Windows PowerShell 5.1 `>`) or with a leading UTF-8 BOM are
converted back to UTF-8 before parsing, with a notice; the signed response hash still decides
the result, and PowerShell 5.1 may already have damaged non-ASCII text, which then fails.
Save captures with `curl -o` (`curl.exe -o` on Windows), then:

```bash
# CLI
npx tsx verifier/tee-verify-stream.ts captured-response --pcr0 <canonical-PCR0>
```

…or open the **[live browser verifier ↗](https://focuxdot.github.io/proof-of-observation/tee-verify.html)**
(source: [`docs/tee-verify.html`](docs/tee-verify.html) — the page served is byte-for-byte this file)
and paste the capture — it verifies entirely on your machine. Full walkthrough: [`docs/TEE.md` §3](docs/TEE.md).

## Reproduce the PCR0

```bash
cd enclave
bash reproducible-build.sh        # double --no-cache build → two byte-identical PCR0s
```

To reproduce the current production value, first check out revision
`19122df6e69d4256e84eb5cf5c875ec4a197bab3`, then compare the result against the canonical
value in [`docs/tee-reproducible-build.md`](docs/tee-reproducible-build.md) **and** against a
running enclave's attestation. A later release must replace both the documented value and revision
only after its final source has passed the same double-build and live-attestation ceremony.

> Requires an `aarch64` host with Docker + the AWS Nitro CLI (pinned versions in the doc).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option.
Third-party attribution: [`NOTICE`](NOTICE).
