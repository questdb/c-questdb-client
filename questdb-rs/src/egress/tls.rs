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

//! Build a `rustls::ClientConfig` for the QWP WebSocket transport.
//!
//! Mirrors the ingress sender's TLS-config flow (`crate::ingress::tls`) and
//! reports failures through the crate-wide [`Error`](crate::Error) surface.
//! The vocabulary of root sources matches the ingress `CertificateAuthority`
//! enum, which is re-exported from `crate::egress` for parity with the
//! connect-string keys.

use std::fs::File;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use zeroize::Zeroizing;

use crate::discovery::LookupAbortHandle;
use crate::discovery::tls::{TlsPeerName, TlsRootsReloader};
use crate::egress::config::{ReaderConfig, TlsVerify};
use crate::error::{Result, fmt};
use crate::ingress::CertificateAuthority;

#[cfg(feature = "insecure-skip-verify")]
mod danger {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::CryptoProvider;
    use rustls::{DigitallySignedStruct, Error, SignatureScheme};
    use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

    #[derive(Debug)]
    pub struct NoCertificateVerification {
        supported_schemes: Vec<SignatureScheme>,
    }

    impl NoCertificateVerification {
        /// Offers the signature schemes of `provider`, the one the client
        /// config was built with.
        pub fn new(provider: &CryptoProvider) -> Self {
            Self {
                supported_schemes: provider
                    .signature_verification_algorithms
                    .supported_schemes(),
            }
        }
    }

    impl ServerCertVerifier for NoCertificateVerification {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.supported_schemes.clone()
        }
    }
}

#[cfg(feature = "tls-webpki-certs")]
fn add_webpki_roots(root_store: &mut RootCertStore) {
    root_store
        .roots
        .extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
}

#[cfg(feature = "tls-native-certs")]
fn add_os_roots(root_store: &mut RootCertStore) -> Result<()> {
    let res = rustls_native_certs::load_native_certs();
    if !res.errors.is_empty() {
        return Err(fmt!(
            TlsError,
            "Could not load OS native TLS certificates: {}",
            res.errors
                .iter()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let total = res.certs.len();
    let (added, ignored) = root_store.add_parsable_certificates(res.certs);
    if added == 0 && ignored > 0 {
        return Err(fmt!(
            TlsError,
            "No valid certificates found in native root store ({} found but were invalid)",
            total
        ));
    }
    Ok(())
}

fn load_pem_file(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let file = File::open(path).map_err(|e| {
        fmt!(
            TlsError,
            "Could not open tls_roots certificate file {:?}: {}",
            path,
            e
        )
    })?;
    CertificateDer::pem_reader_iter(file)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| {
            fmt!(
                TlsError,
                "Could not read tls_roots certificate file {:?}: {}",
                path,
                e
            )
        })
}

/// Build the rustls client config for the negotiated TLS knobs.
///
/// Returns `None` when TLS is disabled (plain `ws://` scheme) — the
/// transport then handshakes directly over the bare TCP stream.
pub(crate) fn build_client_config(
    config: &ReaderConfig,
) -> Result<Option<Arc<rustls::ClientConfig>>> {
    if !config.tls {
        return Ok(None);
    }

    let mut root_store = RootCertStore::empty();

    #[cfg(feature = "insecure-skip-verify")]
    let skip_verify = !config.is_discovery() && matches!(config.tls_verify, TlsVerify::UnsafeOff);
    #[cfg(not(feature = "insecure-skip-verify"))]
    let skip_verify = false;

    if !skip_verify {
        match config.tls_ca {
            #[cfg(feature = "tls-webpki-certs")]
            CertificateAuthority::WebpkiRoots => {
                if config.tls_roots.is_some() {
                    return Err(fmt!(
                        ConfigError,
                        "\"tls_roots\" must be unset when \"tls_ca=webpki_roots\""
                    ));
                }
                add_webpki_roots(&mut root_store);
            }

            #[cfg(feature = "tls-native-certs")]
            CertificateAuthority::OsRoots => {
                if config.tls_roots.is_some() {
                    return Err(fmt!(
                        ConfigError,
                        "\"tls_roots\" must be unset when \"tls_ca=os_roots\""
                    ));
                }
                add_os_roots(&mut root_store)?;
            }

            #[cfg(all(feature = "tls-webpki-certs", feature = "tls-native-certs"))]
            CertificateAuthority::WebpkiAndOsRoots => {
                if config.tls_roots.is_some() {
                    return Err(fmt!(
                        ConfigError,
                        "\"tls_roots\" must be unset when \"tls_ca=webpki_and_os_roots\""
                    ));
                }
                add_webpki_roots(&mut root_store);
                add_os_roots(&mut root_store)?;
            }

            CertificateAuthority::PemFile => {
                let path = config.tls_roots.as_deref().ok_or_else(|| {
                    fmt!(
                        ConfigError,
                        "\"tls_roots\" is required when \"tls_ca=pem_file\""
                    )
                })?;
                let der_certs = match config.tls_roots_password.as_deref() {
                    // No password -> PEM bundle (rustls' native input).
                    None => load_pem_file(Path::new(path))?,
                    // Password -> JKS / PKCS#12 trust store, matching
                    // the Java reference's `KeyStore.getInstance(...)`
                    // surface. Auto-detect by magic.
                    Some(pwd) => crate::keystore_roots::load_truststore_certs(Path::new(path), pwd)
                        .map_err(|e| fmt!(TlsError, "{}", e))?,
                };
                let total = der_certs.len();
                let (added, ignored) = root_store.add_parsable_certificates(der_certs);
                if added == 0 {
                    return Err(fmt!(
                        TlsError,
                        "No valid certificates found in tls_roots {:?} \
                         ({} parsed, {} rejected by rustls)",
                        path,
                        total,
                        ignored
                    ));
                }
            }
        }
    }

    #[cfg_attr(
        not(any(feature = "tls-key-log", feature = "insecure-skip-verify")),
        allow(unused_mut)
    )]
    let mut client_config = crate::tls_crypto::client_config_builder()?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    #[cfg(feature = "tls-key-log")]
    {
        client_config.key_log = Arc::new(rustls::KeyLogFile::new());
    }

    #[cfg(feature = "insecure-skip-verify")]
    if skip_verify {
        let verifier = danger::NoCertificateVerification::new(client_config.crypto_provider());
        client_config
            .dangerous()
            .set_certificate_verifier(Arc::new(verifier));
    }

    Ok(Some(Arc::new(client_config)))
}

/// Build a standalone data-plane [`TlsRootsReloader`] for a discovery [`ReaderConfig`].
///
/// Unconditionally disables TLS client authentication and certificate-verification
/// skipping, and scrubs the copied keystore password via `Zeroizing`.
pub(crate) fn build_discovery_roots_reloader(
    config: &ReaderConfig,
) -> Result<Arc<TlsRootsReloader>> {
    if !config.is_discovery() || !config.tls {
        return Err(fmt!(
            ConfigError,
            "coordinator discovery data-plane TLS requires discovery mode with TLS enabled"
        ));
    }
    if matches!(config.tls_verify, TlsVerify::UnsafeOff) {
        return Err(fmt!(
            ConfigError,
            "'tls_verify=unsafe_off' is forbidden in discovery mode; TLS certificate verification is mandatory"
        ));
    }
    let password = config
        .tls_roots_password
        .as_ref()
        .map(|pwd| Zeroizing::new(pwd.clone()));
    let reloader = TlsRootsReloader::new(config.tls_roots.clone(), password, config.tls_ca)?;
    Ok(Arc::new(reloader))
}

/// Build a `rustls::ClientConnection` for a discovered QuestDB data-plane server
/// using a pool-shared or standalone [`TlsRootsReloader`] and explicit [`TlsPeerName`]
/// SAN override.
///
/// TLS client authentication is unconditionally disabled on `TlsRootsReloader`, and
/// insecure certificate-verification skipping is impossible.
pub(crate) fn create_discovery_tls_connection(
    reloader: &TlsRootsReloader,
    peer_name: &TlsPeerName,
    deadline: Instant,
    abort: &LookupAbortHandle,
) -> Result<rustls::ClientConnection> {
    let client_config = reloader.client_config(deadline, abort)?;
    rustls::ClientConnection::new(client_config, peer_name.server_name())
        .map_err(|e| fmt!(TlsError, "rustls handshake setup failed: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress::config::ReaderConfig;
    use crate::error::ErrorCode;
    use std::io::Write;

    fn config_with_roots(path: &str) -> ReaderConfig {
        ReaderConfig::from_conf(format!("wss::addr=h:9000;tls_ca=pem_file;tls_roots={path}"))
            .unwrap()
    }

    #[test]
    fn pem_file_empty_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("empty.pem");
        std::fs::File::create(&path).unwrap();
        let cfg = config_with_roots(path.to_str().unwrap());
        let err = build_client_config(&cfg).unwrap_err();
        assert_eq!(err.code(), ErrorCode::TlsError);
        assert!(
            err.msg().contains("No valid certificates"),
            "got: {}",
            err.msg()
        );
    }

    #[test]
    fn pem_file_all_invalid_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("garbage.pem");
        let mut f = std::fs::File::create(&path).unwrap();
        // A syntactically valid PEM block whose body is not a valid DER
        // certificate. `pem_reader_iter` parses it; rustls then rejects
        // the bytes — so `added == 0 && ignored > 0`.
        writeln!(
            f,
            "-----BEGIN CERTIFICATE-----\nbm90LWEtY2VydA==\n-----END CERTIFICATE-----"
        )
        .unwrap();
        let cfg = config_with_roots(path.to_str().unwrap());
        let err = build_client_config(&cfg).unwrap_err();
        assert_eq!(err.code(), ErrorCode::TlsError);
        assert!(
            err.msg().contains("rejected by rustls"),
            "got: {}",
            err.msg()
        );
    }

    #[test]
    fn pem_file_missing_rejected() {
        let cfg = config_with_roots("/this/path/does/not/exist.pem");
        let err = build_client_config(&cfg).unwrap_err();
        assert_eq!(err.code(), ErrorCode::TlsError);
        assert!(err.msg().contains("Could not open"), "got: {}", err.msg());
    }

    fn tls_fixture_path(name: &str) -> std::path::PathBuf {
        let mut p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        p.pop();
        p.push("tls_certs");
        p.push(name);
        p
    }

    #[test]
    fn discovery_roots_reloader_enforces_invariants_and_creates_san_override_connection() {
        // Static config is rejected.
        let static_cfg = ReaderConfig::from_conf("wss::addr=localhost:9000;").unwrap();
        let err = build_discovery_roots_reloader(&static_cfg).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);

        // Mutated tls_verify=UnsafeOff is rejected even when insecure-skip-verify is compiled in.
        let ca_path = tls_fixture_path("server_rootCA.pem");
        let mut disc_cfg = ReaderConfig::from_conf(format!(
            "wss::discovery=coord1:9093;tls_roots={};",
            ca_path.display()
        ))
        .expect("discovery config");
        disc_cfg.tls_verify = TlsVerify::UnsafeOff;
        let err = build_discovery_roots_reloader(&disc_cfg).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);

        // Missing root file fails closed with data-plane TlsError and redacts the raw path.
        let missing = "/secret-tenant-dir/missing-ca-file.pem";
        let missing_cfg =
            ReaderConfig::from_conf(format!("wss::discovery=coord1:9093;tls_roots={missing};"))
                .expect("discovery config with missing file");
        let err = build_discovery_roots_reloader(&missing_cfg).unwrap_err();
        assert_eq!(err.code(), ErrorCode::TlsError);
        assert!(!err.is_coordinator_tls_error());
        assert!(!err.msg().contains("secret-tenant-dir"), "{}", err.msg());
        assert!(!err.msg().contains("missing-ca-file.pem"), "{}", err.msg());

        // Valid PEM root builds reloader and accepts DNS and IP TlsPeerName overrides.
        let valid_cfg = ReaderConfig::from_conf(format!(
            "wss::discovery=coord1:9093;tls_roots={};",
            ca_path.display()
        ))
        .expect("valid discovery config");
        let reloader = build_discovery_roots_reloader(&valid_cfg).expect("build reloader");
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let abort = LookupAbortHandle::new();

        let dns_peer = TlsPeerName::parse("localhost").expect("dns peer");
        let _conn_dns =
            create_discovery_tls_connection(&reloader, &dns_peer, deadline, &abort).expect("dns");

        let ip_peer = TlsPeerName::parse("[::1]").expect("ip peer");
        let _conn_ip =
            create_discovery_tls_connection(&reloader, &ip_peer, deadline, &abort).expect("ip");
    }
}
