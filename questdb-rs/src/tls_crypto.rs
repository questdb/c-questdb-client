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
}
