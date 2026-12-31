// SPDX-License-Identifier: MIT OR Apache-2.0
// Grok Build CLI 0.2.101 TLS：rustls 0.23.37 + aws-lc-rs，ALPN=h2,http/1.1。
// 独立于既有 ring 兜底，避免为一个画像改变所有无画像请求的 ClientHello。

use attest::tls_profile::{CertPolicy, ExtOrder, GreasePolicy, TlsProfile, TlsVersion};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, SignatureScheme, StreamOwned};
use std::sync::{Arc, OnceLock};
use vsock::VsockStream;

pub fn connect(
    profile: &TlsProfile,
    sock: VsockStream,
    sni: &str,
) -> Result<StreamOwned<ClientConnection, VsockStream>, String> {
    validate_shape(profile)?;
    let mut roots = RootCertStore::empty();
    match profile.cert_policy {
        CertPolicy::WebpkiRoots => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    let generation = GrokGeneration::of(profile.spec_id);
    // Grok 0.2.101 used classical groups only. Starting with 1.0.24
    // (spec #11), the official CLI enables X25519MLKEM768 first; 1.0.122 (spec #19) keeps it.
    provider.kx_groups = if generation != GrokGeneration::Classical {
        vec![
            rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
            rustls::crypto::aws_lc_rs::kx_group::X25519,
            rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
            rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
        ]
    } else {
        vec![
            rustls::crypto::aws_lc_rs::kx_group::X25519,
            rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
            rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
        ]
    };
    provider.signature_verification_algorithms = grok_signature_algorithms(generation);
    let versions: &[&'static rustls::SupportedProtocolVersion] = match profile.min_negotiated {
        TlsVersion::Tls12 => &[&rustls::version::TLS13, &rustls::version::TLS12],
        TlsVersion::Tls13 => &[&rustls::version::TLS13],
    };
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .map_err(|e| format!("rustls/aws-lc protocol versions: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = profile.alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    let server_name =
        ServerName::try_from(sni.to_owned()).map_err(|e| format!("SNI 非法: {e:?}"))?;
    let conn = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| format!("rustls/aws-lc TLS 初始化失败: {e}"))?;
    Ok(StreamOwned::new(conn, sock))
}

/// Which official Grok build a rustls/aws-lc spec stands for. The canonical bytes of these specs
/// differ only in their label, so the ClientHello differences are keyed on the spec id.
#[derive(Clone, Copy, PartialEq, Eq)]
enum GrokGeneration {
    /// Spec #4, Grok 0.2.101: classical groups, no ECDSA P-521.
    Classical,
    /// Spec #11, Grok 1.0.24: X25519MLKEM768 first, ECDSA P-521.
    PqHybrid,
    /// Spec #19, Grok 1.0.122 (rustls 0.23.46): as #11, with ML-DSA-44/65/87 closing
    /// signature_algorithms (0x0904, 0x0905, 0x0906). Spec #20 is the same without ALPN, for a
    /// WebSocket connection.
    PqHybridMlDsa,
}

impl GrokGeneration {
    fn of(spec_id: u32) -> Self {
        match spec_id {
            19 | 20 => Self::PqHybridMlDsa,
            11 => Self::PqHybrid,
            _ => Self::Classical,
        }
    }
}

fn grok_signature_algorithms(
    generation: GrokGeneration,
) -> rustls::crypto::WebPkiSupportedAlgorithms {
    static CLASSICAL: OnceLock<rustls::crypto::WebPkiSupportedAlgorithms> = OnceLock::new();
    static PQ_HYBRID: OnceLock<rustls::crypto::WebPkiSupportedAlgorithms> = OnceLock::new();
    static PQ_HYBRID_ML_DSA: OnceLock<rustls::crypto::WebPkiSupportedAlgorithms> = OnceLock::new();
    let slot = match generation {
        GrokGeneration::Classical => &CLASSICAL,
        GrokGeneration::PqHybrid => &PQ_HYBRID,
        GrokGeneration::PqHybridMlDsa => &PQ_HYBRID_ML_DSA,
    };
    *slot.get_or_init(|| {
        let base = rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms;
        let mut all = base.all.to_vec();
        let mut mapping = base
            .mapping
            .iter()
            .copied()
            .filter(|(scheme, _)| {
                generation != GrokGeneration::Classical
                    || *scheme != SignatureScheme::ECDSA_NISTP521_SHA512
            })
            .collect::<Vec<_>>();
        if generation == GrokGeneration::PqHybridMlDsa {
            // The order rustls 0.23.46 lists them in; the mapping order is the wire order.
            all.extend([
                webpki::aws_lc_rs::ML_DSA_44,
                webpki::aws_lc_rs::ML_DSA_65,
                webpki::aws_lc_rs::ML_DSA_87,
            ]);
            mapping.extend([
                (SignatureScheme::ML_DSA_44, ML_DSA_44),
                (SignatureScheme::ML_DSA_65, ML_DSA_65),
                (SignatureScheme::ML_DSA_87, ML_DSA_87),
            ]);
        }
        rustls::crypto::WebPkiSupportedAlgorithms {
            all: Box::leak(all.into_boxed_slice()),
            mapping: Box::leak(mapping.into_boxed_slice()),
        }
    })
}

type VerificationAlgorithms = &'static [&'static dyn rustls::pki_types::SignatureVerificationAlgorithm];
static ML_DSA_44: VerificationAlgorithms = &[webpki::aws_lc_rs::ML_DSA_44];
static ML_DSA_65: VerificationAlgorithms = &[webpki::aws_lc_rs::ML_DSA_65];
static ML_DSA_87: VerificationAlgorithms = &[webpki::aws_lc_rs::ML_DSA_87];

fn validate_shape(profile: &TlsProfile) -> Result<(), String> {
    if !profile.cipher_list.is_empty() || !profile.sigalgs.is_empty() || !profile.groups.is_empty()
    {
        return Err("rustls/aws-lc 画像只允许固定 provider 默认 cipher/sigalg/group".into());
    }
    if profile.grease != GreasePolicy::Disabled || profile.ext_order != ExtOrder::PermutePerSession
    {
        return Err("Grok rustls/aws-lc 画像要求 GREASE=Disabled + 每连接扩展随机序".into());
    }
    Ok(())
}
