/*******************************************************************************
 *     ___                  _   ____  ____
 *    / _ \ _   _  ___  ___| |_|  _ \| __ )
 *   | | | | | | |/ _ \/ __| __| | | |  _ \
 *   | |_| | |_| |  __/\__ \ |_| |_| | |_) |
 *    \__\_\\__,_|\___||___/\__|____/|____/
 *
 *  Copyright (c) 2014-2019 Appsicle
 *  Copyright (c) 2019-2025 QuestDB
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *
 ******************************************************************************/

//! The rustls crypto provider that TLS connections run on.
//!
//! Shared by the ingress senders, the OIDC identity-provider calls and the
//! egress reader. rustls 0.23.49 deprecates `ClientConfig::builder()`, which
//! looked the provider up implicitly, in favour of `builder_with_provider()`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, ConfigBuilder, WantsVerifier};

use crate::error::{Result, fmt};

/// The provider to build TLS configs with: the process-wide default if the
/// application installed one with [`CryptoProvider::install_default`], else
/// the provider of the enabled crypto feature.
///
/// That is the provider the deprecated `ClientConfig::builder()` picked,
/// except that this does not install the feature's provider as the process
/// default: that choice belongs to the application.
///
/// Logs a warning, once per process, if the provider offers no post-quantum
/// key exchange.
pub(crate) fn provider() -> Arc<CryptoProvider> {
    let (provider, origin) = match CryptoProvider::get_default() {
        Some(provider) => (Arc::clone(provider), Origin::Installed),
        None => (Arc::new(feature_provider()), Origin::Feature),
    };
    warn_once_if_classical(&provider, origin);
    provider
}

/// Where [`provider`] took the provider from.
#[derive(Clone, Copy)]
enum Origin {
    /// The process-wide default that the application installed.
    Installed,
    /// The enabled crypto feature. Only `ring-crypto`'s provider lacks ML-KEM.
    Feature,
}

/// Log, once per process, that TLS connections offer no post-quantum key
/// exchange because `provider`, taken from `origin`, has no ML-KEM group. A
/// warning, not an error: the classical groups still protect the connection
/// today, but not traffic recorded now against a future quantum computer.
fn warn_once_if_classical(provider: &CryptoProvider, origin: Origin) {
    static WARNED: AtomicBool = AtomicBool::new(false);
    if let Some(warning) = classical_kx_warning(&WARNED, provider, origin) {
        log::warn!("{warning}");
    }
}

fn classical_kx_warning(
    warned: &AtomicBool,
    provider: &CryptoProvider,
    origin: Origin,
) -> Option<&'static str> {
    if offers_post_quantum_kx(provider) || warned.swap(true, Ordering::Relaxed) {
        return None;
    }
    Some(match origin {
        Origin::Installed => {
            "questdb: TLS connections offer no post-quantum key exchange: the process-wide \
             rustls CryptoProvider has no ML-KEM group; install \
             rustls::crypto::aws_lc_rs::default_provider() to offer the X25519MLKEM768 hybrid"
        }
        Origin::Feature => {
            "questdb: TLS connections offer no post-quantum key exchange: ring, the backend of \
             the `ring-crypto` feature, has no ML-KEM; use the default `aws-lc-crypto` feature \
             to offer the X25519MLKEM768 hybrid"
        }
    })
}

/// The key exchange groups with ML-KEM in them, by IANA code point, as
/// rustls 0.23.48 has no `NamedGroup` variant for SecP384r1MLKEM1024.
const POST_QUANTUM_GROUPS: [u16; 6] = [
    0x0200, // MLKEM512
    0x0201, // MLKEM768
    0x0202, // MLKEM1024
    0x11eb, // SecP256r1MLKEM768
    0x11ec, // X25519MLKEM768
    0x11ed, // SecP384r1MLKEM1024
];

/// Whether `provider` offers a key exchange group with ML-KEM in it: a
/// hybrid with an elliptic curve, or ML-KEM on its own. Not just
/// X25519MLKEM768: a provider configured with another one is not classical.
fn offers_post_quantum_kx(provider: &CryptoProvider) -> bool {
    provider
        .kx_groups
        .iter()
        .any(|group| POST_QUANTUM_GROUPS.contains(&u16::from(group.name())))
}

// `build.rs` enforces exactly one crypto feature wherever this module compiles.
#[cfg(feature = "aws-lc-crypto")]
fn feature_provider() -> CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

#[cfg(feature = "ring-crypto")]
#[allow(deprecated)] // rustls deprecates its ring provider for lacking post-quantum key exchange.
fn feature_provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// A builder for a client config on [`provider`] that enables TLS 1.2 and 1.3.
pub(crate) fn client_config_builder() -> Result<ConfigBuilder<ClientConfig, WantsVerifier>> {
    ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| {
            fmt!(
                TlsError,
                "Could not configure TLS with the rustls crypto provider: {}",
                e
            )
        })
}

/// Moves `X25519MLKEM768` to index 0 when supported later in `kx_groups`, avoiding a clone when
/// it is already preferred or absent.
#[cfg(feature = "_discovery")]
fn prefer_x25519_mlkem768(provider: Arc<CryptoProvider>) -> Arc<CryptoProvider> {
    const X25519_MLKEM768_CODE_POINT: u16 = 0x11ec;
    let Some(idx) = provider
        .kx_groups
        .iter()
        .position(|group| u16::from(group.name()) == X25519_MLKEM768_CODE_POINT)
    else {
        return provider;
    };
    if idx == 0 {
        return provider;
    }
    let mut cloned = (*provider).clone();
    let group = cloned.kx_groups.remove(idx);
    cloned.kx_groups.insert(0, group);
    Arc::new(cloned)
}

#[cfg(feature = "_discovery")]
fn client_config_builder_tls13_with_provider(
    prov: Arc<CryptoProvider>,
) -> Result<ConfigBuilder<ClientConfig, WantsVerifier>> {
    let prov = prefer_x25519_mlkem768(prov);
    if !offers_post_quantum_kx(&prov) {
        crate::discovery::warn_discovery_throttled(
            crate::discovery::DiscoveryWarnEvent::ClassicalTlsKeyExchange,
            "active TLS crypto provider offers only classical key exchange groups; enable aws-lc-crypto or install a provider supporting X25519MLKEM768",
        );
    }
    ClientConfig::builder_with_provider(prov)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| {
            fmt!(
                TlsError,
                "Could not configure TLS 1.3 with the rustls crypto provider: {}",
                e
            )
            .with_coordinator_tls_error()
        })
}

/// A builder for a coordinator discovery client config restricted strictly to TLS 1.3.
///
/// Uses `builder_with_provider` explicitly so dual-provider builds never rely on rustls's
/// implicit default provider, prefers `X25519MLKEM768` when supported, logs a once-per-process
/// classical-suite advisory otherwise, and never enables `SSLKEYLOGFILE`.
#[cfg(feature = "_discovery")]
pub(crate) fn client_config_builder_tls13() -> Result<ConfigBuilder<ClientConfig, WantsVerifier>> {
    client_config_builder_tls13_with_provider(provider())
}

/// Streaming SHA-256 hasher backed by the crate's active crypto provider (`aws-lc-rs` or `ring`).
#[cfg(feature = "_discovery")]
pub(crate) struct Sha256Hasher {
    #[cfg(feature = "aws-lc-crypto")]
    ctx: aws_lc_rs::digest::Context,
    #[cfg(feature = "ring-crypto")]
    ctx: ring::digest::Context,
}

#[cfg(feature = "_discovery")]
impl Sha256Hasher {
    pub(crate) fn new() -> Self {
        #[cfg(feature = "aws-lc-crypto")]
        let ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
        #[cfg(feature = "ring-crypto")]
        let ctx = ring::digest::Context::new(&ring::digest::SHA256);
        Self { ctx }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        self.ctx.update(data);
    }

    pub(crate) fn finish(self) -> [u8; 32] {
        let digest = self.ctx.finish();
        let mut out = [0u8; 32];
        out.copy_from_slice(digest.as_ref());
        out
    }
}

/// Computes the 32-byte SHA-256 digest of `data` using the crate's active crypto provider.
#[cfg(feature = "_discovery")]
#[allow(dead_code)]
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256Hasher::new();
    hasher.update(data);
    hasher.finish()
}

/// A builder for a test server config on [`provider`], the provider of the
/// client under test, that enables TLS 1.2 and 1.3. For the senders' tests:
/// the reader's TLS tests are in `tests/egress_tls.rs`.
#[cfg(all(
    test,
    any(
        feature = "_sender-tcp",
        feature = "_sender-http",
        feature = "_sender-qwp-ws",
        feature = "_oidc"
    )
))]
pub(crate) fn server_config_builder() -> ConfigBuilder<rustls::ServerConfig, WantsVerifier> {
    rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("crypto provider supports TLS 1.2 and 1.3")
}

#[cfg(test)]
mod tests {
    use super::*;

    use rustls::NamedGroup;
    use rustls::crypto::SupportedKxGroup;
    #[cfg(feature = "aws-lc-crypto")]
    use rustls::crypto::aws_lc_rs::kx_group;
    #[cfg(feature = "ring-crypto")]
    use rustls::crypto::ring::kx_group;

    /// The feature's provider, offering `kx_groups` instead of its own.
    fn offering(kx_groups: Vec<&'static dyn SupportedKxGroup>) -> CryptoProvider {
        CryptoProvider {
            kx_groups,
            ..feature_provider()
        }
    }

    #[test]
    fn the_post_quantum_code_points_are_the_ml_kem_groups() {
        let ml_kem = [
            NamedGroup::MLKEM512,
            NamedGroup::MLKEM768,
            NamedGroup::MLKEM1024,
            NamedGroup::secp256r1MLKEM768,
            NamedGroup::X25519MLKEM768,
        ];
        for group in ml_kem {
            assert!(POST_QUANTUM_GROUPS.contains(&u16::from(group)), "{group:?}");
        }
        let classical = [
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
            NamedGroup::secp521r1,
            NamedGroup::X25519,
            NamedGroup::X448,
            NamedGroup::FFDHE2048,
        ];
        for group in classical {
            assert!(
                !POST_QUANTUM_GROUPS.contains(&u16::from(group)),
                "{group:?}"
            );
        }
    }

    /// The warning for [`Origin::Feature`] names `ring-crypto`, so no other
    /// feature's provider may lack ML-KEM.
    #[test]
    fn only_the_aws_lc_feature_offers_post_quantum_kx() {
        assert_eq!(
            offers_post_quantum_kx(&feature_provider()),
            cfg!(feature = "aws-lc-crypto")
        );
    }

    #[cfg(feature = "aws-lc-crypto")]
    #[test]
    fn any_ml_kem_group_counts_as_post_quantum() {
        let ml_kem = [
            kx_group::X25519MLKEM768,
            kx_group::SECP256R1MLKEM768,
            kx_group::MLKEM768,
            kx_group::MLKEM1024,
        ];
        for group in ml_kem {
            let provider = offering(vec![kx_group::X25519, group]);
            assert!(offers_post_quantum_kx(&provider), "{:?}", group.name());
        }
        let classical = offering(vec![
            kx_group::SECP384R1,
            kx_group::X25519,
            kx_group::SECP256R1,
        ]);
        assert!(!offers_post_quantum_kx(&classical));
    }

    #[test]
    fn a_classical_provider_is_warned_about_once() {
        let classical = offering(vec![kx_group::X25519]);
        let warned = AtomicBool::new(false);
        let warning =
            classical_kx_warning(&warned, &classical, Origin::Installed).expect("first use warns");
        assert!(
            warning.contains("TLS connections offer no post-quantum key exchange"),
            "{warning}"
        );
        assert!(
            warning.contains("install rustls::crypto::aws_lc_rs::default_provider()"),
            "{warning}"
        );
        assert!(classical_kx_warning(&warned, &classical, Origin::Installed).is_none());
        assert!(classical_kx_warning(&warned, &classical, Origin::Feature).is_none());

        let warned = AtomicBool::new(false);
        let warning = classical_kx_warning(&warned, &classical, Origin::Feature).unwrap();
        assert!(
            warning.contains("use the default `aws-lc-crypto` feature"),
            "{warning}"
        );
    }

    #[cfg(feature = "aws-lc-crypto")]
    #[test]
    fn a_post_quantum_provider_is_not_warned_about() {
        let warned = AtomicBool::new(false);
        let hybrid_last = offering(vec![kx_group::X25519, kx_group::X25519MLKEM768]);
        assert!(classical_kx_warning(&warned, &hybrid_last, Origin::Installed).is_none());
        assert!(classical_kx_warning(&warned, &feature_provider(), Origin::Feature).is_none());
        // Nor does it use up the warning.
        let classical = offering(vec![kx_group::X25519]);
        assert!(classical_kx_warning(&warned, &classical, Origin::Installed).is_some());
    }

    #[cfg(feature = "_discovery")]
    #[test]
    fn sha256_matches_nist_vectors_and_streaming_chunks() {
        let to_hex = |bytes: [u8; 32]| -> String {
            let mut s = String::with_capacity(64);
            for b in bytes {
                s.push_str(&format!("{b:02x}"));
            }
            s
        };

        assert_eq!(
            to_hex(sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            to_hex(sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let long = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        let expected_long = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
        assert_eq!(to_hex(sha256(long)), expected_long);

        // Streaming across uneven chunk boundaries produces the identical digest.
        let mut hasher = Sha256Hasher::new();
        hasher.update(&long[..1]);
        hasher.update(&long[1..17]);
        hasher.update(&long[17..17]);
        hasher.update(&long[17..]);
        assert_eq!(to_hex(hasher.finish()), expected_long);
    }

    #[cfg(feature = "_discovery")]
    #[test]
    fn tls13_builder_succeeds_and_omits_key_log() {
        let config = client_config_builder_tls13()
            .expect("default provider supports TLS 1.3")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        assert!(
            !config.key_log.will_log("CLIENT_HANDSHAKE_TRAFFIC_SECRET"),
            "coordinator TLS 1.3 config must never enable key logging"
        );
    }

    #[cfg(feature = "_discovery")]
    #[test]
    fn tls13_builder_rejects_provider_without_tls13_cipher_suites() {
        let mut tls12_only = feature_provider();
        tls12_only
            .cipher_suites
            .retain(|suite| suite.version() == &rustls::version::TLS12);
        assert!(
            !tls12_only.cipher_suites.is_empty(),
            "test fixture requires at least one TLS 1.2 cipher suite"
        );

        let err = client_config_builder_tls13_with_provider(Arc::new(tls12_only)).unwrap_err();
        assert_eq!(err.code(), crate::ErrorCode::TlsError);
        assert!(
            err.is_coordinator_tls_error(),
            "missing TLS 1.3 support must carry coordinator TLS provenance"
        );
    }

    #[cfg(all(feature = "_discovery", feature = "aws-lc-crypto"))]
    #[test]
    fn tls13_builder_moves_x25519_mlkem768_first() {
        let reordered = Arc::new(offering(vec![
            kx_group::SECP256R1,
            kx_group::X25519,
            kx_group::X25519MLKEM768,
        ]));
        let builder = client_config_builder_tls13_with_provider(reordered)
            .expect("provider with TLS 1.3 cipher suites must build");
        let preferred = builder.crypto_provider();
        assert_eq!(
            preferred.kx_groups[0].name(),
            NamedGroup::X25519MLKEM768,
            "X25519MLKEM768 must be preferred first when supported"
        );
        assert_eq!(preferred.kx_groups[1].name(), NamedGroup::secp256r1);
        assert_eq!(preferred.kx_groups[2].name(), NamedGroup::X25519);
    }
}
