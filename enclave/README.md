# proof-of-observation enclave (`attest`)

The measured AWS Nitro enclave that performs **attested observation**: it terminates the
upstream TLS connection *inside* the enclave,
streams and hashes the response, and signs an observation over a `tee-exchange-v2` to `-v6`
field-decomposition statement (Ed25519). For v3 it also decodes the response `Content-Encoding` and applies the
per-request extraction rules for the model and the answer text. For v4 it passes the bytes of a WebSocket connection
through, reads the messages in them and signs each turn on its own. For v5 and v6 it also reads the request
it sends (decoded by its `Content-Encoding`, as the upstream reads it) at the places given by per-request rules
and signs what it found there. The signing key is generated at boot and **never
leaves the enclave**; an NSM attestation binds the signing public key + PCR0 to the AWS
Nitro root.

This crate is the **trust-critical core** — what it does is exactly what the published PCR0
measures, so it is meant to stay small and to change rarely.

## What is measured (TCB boundary)

Compiled into `/attest` and measured by PCR0:

- `Cargo.toml`, `Cargo.lock`, `Dockerfile`
- `src/{main.rs, lib.rs, frame.rs, http1.rs, statement.rs, body_decode.rs, extract.rs, ws_read.rs, ws_turn.rs, ws_session.rs, tls_profile.rs, h2_client.rs, egress_boring.rs, egress_openssl.rs, egress_rustls_aws_lc.rs}`
- `src/ca-bundle.pem`
- `vendor/btls-sys/**` — `btls-sys` 0.5.6 with BoringSSL's ML-DSA signature algorithms registered (see `vendor/btls-sys/WOKEY-PATCH.md`)

**Not** measured (test-only, a separate binary, or not `COPY`-ed into the build image):

- `src/bin/profile-encode.rs` — a separate offline encoder binary. `cargo build` compiles it, but only `/attest` is `COPY`-ed into the image, so its contents never affect PCR0
- `tests/` — golden vectors, run via `cargo test`
- `signing-vectors.json` — `#[cfg(test)]` golden; stripped from the release binary, not in the image
- `specs/*.json` — example profiles for the `profile-encode` tool
- `*.sh` / `*.py` / `*.service` — host-side operations, not the enclave

## Build it reproducibly / verify PCR0

The point of a measured PCR0 is that anyone can recompute it from source. Full procedure:
[`../docs/tee-reproducible-build.md`](../docs/tee-reproducible-build.md). In short:

1. On an `aarch64` host with the pinned toolchain (Docker + Nitro CLI versions in that doc),
   build twice with `--no-cache`; the two PCR0s must be byte-identical. (`reproducible-build.sh`
   automates the double build + comparison.)
2. Compare your PCR0 against the **canonical PCR0** published in that doc.
3. Compare the PCR0 inside a running enclave's NSM attestation (any bundle's
   `proof.attestation`) against the same value.

A three-way match — your build == doc == live attestation — proves the running enclave is
compiled from exactly this source, with nothing smuggled in.

## What it does *not* guarantee

Integrity / authenticity, **not** confidentiality: the relay node still transiently handles
plaintext (it is just never persisted). See [`../docs/TEE.md`](../docs/TEE.md) §2.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at
your option (`SPDX-License-Identifier: MIT OR Apache-2.0`). Third-party attribution: see
[`NOTICE`](NOTICE).
