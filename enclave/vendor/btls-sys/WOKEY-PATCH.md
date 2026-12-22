# btls-sys 0.5.6 with one Wokey patch

Unpacked from crates.io `btls-sys` 0.5.6 (`.crate` sha256
`9b1b8638a2e1c38a5ae4efa90ae57e643baec35a30d03fc5b399b893adc4954b`, the checksum Cargo.lock had for it).
Two changes, nothing else:

- `patches/wokey-mldsa-sigalgs.patch` (new): registers the TLS 1.3 ML-DSA signature algorithms
  `mldsa44` (0x0904), `mldsa65` (0x0905) and `mldsa87` (0x0906) in BoringSSL's signature algorithm tables,
  using the `EVP_PKEY_ML_DSA_*` key types this BoringSSL already has. Without it `set_sigalgs_list` rejects
  them, so a TLS profile cannot list them in `signature_algorithms`.
- `build/main.rs`: applies that patch after the crate's own patches.
