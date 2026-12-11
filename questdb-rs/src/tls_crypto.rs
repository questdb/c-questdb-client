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
pub(crate) fn provider() -> Arc<CryptoProvider> {
    match CryptoProvider::get_default() {
        Some(provider) => Arc::clone(provider),
        None => Arc::new(feature_provider()),
    }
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
