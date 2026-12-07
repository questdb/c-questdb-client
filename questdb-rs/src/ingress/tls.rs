use crate::error::{Result, fmt};
use crate::ingress::CertificateAuthority;
#[cfg(any(
    feature = "_sender-tcp",
    feature = "_sender-http",
    feature = "_sender-qwp-ws",
    feature = "_oidc"
))]
use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use std::fs::File;
use std::path::Path;
#[cfg(any(
    feature = "_sender-tcp",
    feature = "_sender-http",
    feature = "_sender-qwp-ws",
    feature = "_oidc"
))]
use std::sync::Arc;

#[cfg(feature = "insecure-skip-verify")]
mod danger {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::{DigitallySignedStruct, Error, SignatureScheme};
    use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

    #[derive(Debug)]
    pub struct NoCertificateVerification {}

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

        #[cfg(feature = "aws-lc-crypto")]
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }

        // rustls 0.23.48 deprecates the ring provider for lacking post-quantum key
        // exchange; this reads only its signature schemes.
        #[cfg(feature = "ring-crypto")]
        #[allow(deprecated)]
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
}

#[cfg(all(
    feature = "tls-webpki-certs",
    any(
        feature = "_sender-tcp",
        feature = "_sender-http",
        feature = "_sender-qwp-ws",
        feature = "_oidc"
    ),
))]
fn add_webpki_roots(root_store: &mut RootCertStore) {
    root_store
        .roots
        .extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
}

#[cfg(all(
    feature = "tls-native-certs",
    any(
        feature = "_sender-tcp",
        feature = "_sender-http",
        feature = "_sender-qwp-ws",
        feature = "_oidc"
    ),
))]
fn unpack_os_native_certs(
    res: rustls_native_certs::CertificateResult,
) -> crate::Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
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

    Ok(res.certs)
}

#[cfg(all(
    feature = "tls-native-certs",
    any(
        feature = "_sender-tcp",
        feature = "_sender-http",
        feature = "_sender-qwp-ws",
        feature = "_oidc"
    ),
))]
fn add_os_roots(root_store: &mut RootCertStore) -> crate::Result<()> {
    let os_certs = unpack_os_native_certs(rustls_native_certs::load_native_certs())?;

    let (valid_count, invalid_count) = root_store.add_parsable_certificates(os_certs);
    if valid_count == 0 && invalid_count > 0 {
        return Err(fmt!(
            TlsError,
            "No valid certificates found in native root store ({} found but were invalid)",
            invalid_count
        ));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub(crate) enum TlsSettings {
    #[cfg(feature = "insecure-skip-verify")]
    SkipVerify,

    #[cfg(feature = "tls-webpki-certs")]
    WebpkiRoots,

    #[cfg(feature = "tls-native-certs")]
    OsRoots,

    #[cfg(all(feature = "tls-webpki-certs", feature = "tls-native-certs"))]
    WebpkiAndOsRoots,

    /// PEM-encoded trust bundle or pre-extracted DER bytes from a
    /// JKS/PKCS#12 keystore. By the time we land here both flavours
    /// look identical to rustls — just a list of DER certs.
    #[cfg_attr(
        not(any(
            feature = "_sender-tcp",
            feature = "_sender-http",
            feature = "_sender-qwp-ws",
            feature = "_oidc"
        )),
        allow(dead_code)
    )]
    PemFile(Vec<CertificateDer<'static>>),
}

impl TlsSettings {
    pub fn build(
        enabled: bool,

        #[cfg(feature = "insecure-skip-verify")] verify_hostname: bool,

        ca: CertificateAuthority,
        roots: Option<&Path>,

        // QWP/WebSocket only — unlocks `tls_roots` when it's a JKS
        // or PKCS#12 keystore instead of a PEM bundle. Other ingress
        // transports always pass `None`; the parameter is wired
        // through unconditionally so this function signature stays
        // identical across feature configurations.
        keystore_password: Option<&str>,
    ) -> Result<Option<Self>> {
        if !enabled {
            return Ok(None);
        }

        #[cfg(feature = "insecure-skip-verify")]
        if !verify_hostname {
            return Ok(Some(TlsSettings::SkipVerify));
        }

        // Without the keystore feature compiled in, the caller can
        // never set `keystore_password` to `Some(_)`. Silence the
        // dead-code lint without faking a use.
        #[cfg(not(feature = "_keystore-roots"))]
        let _ = keystore_password;

        Ok(Some(match (ca, roots) {
            #[cfg(feature = "tls-webpki-certs")]
            (CertificateAuthority::WebpkiRoots, None) => TlsSettings::WebpkiRoots,

            #[cfg(feature = "tls-webpki-certs")]
            (CertificateAuthority::WebpkiRoots, Some(_)) => {
                return Err(fmt!(
                    ConfigError,
                    "Config parameter \"tls_roots\" must be unset when \"tls_ca\" is set to \"webpki_roots\"."
                ));
            }

            #[cfg(feature = "tls-native-certs")]
            (CertificateAuthority::OsRoots, None) => TlsSettings::OsRoots,

            #[cfg(feature = "tls-native-certs")]
            (CertificateAuthority::OsRoots, Some(_)) => {
                return Err(fmt!(
                    ConfigError,
                    "Config parameter \"tls_roots\" must be unset when \"tls_ca\" is set to \"os_roots\"."
                ));
            }

            #[cfg(all(feature = "tls-webpki-certs", feature = "tls-native-certs"))]
            (CertificateAuthority::WebpkiAndOsRoots, None) => TlsSettings::WebpkiAndOsRoots,

            #[cfg(all(feature = "tls-webpki-certs", feature = "tls-native-certs"))]
            (CertificateAuthority::WebpkiAndOsRoots, Some(_)) => {
                return Err(fmt!(
                    ConfigError,
                    "Config parameter \"tls_roots\" must be unset when \"tls_ca\" is set to \"webpki_and_os_roots\"."
                ));
            }

            (CertificateAuthority::PemFile, None) => {
                return Err(fmt!(
                    ConfigError,
                    "Config parameter \"tls_roots\" is required when \"tls_ca\" is set to \"pem_file\"."
                ));
            }

            (CertificateAuthority::PemFile, Some(pem_file)) => {
                #[cfg(feature = "_keystore-roots")]
                if let Some(pwd) = keystore_password {
                    // tls_roots names a JKS / PKCS#12 keystore; the
                    // password unlocks it. Trusted-certificate entries
                    // become rustls roots.
                    let der_certs = crate::keystore_roots::load_truststore_certs(pem_file, pwd)
                        .map_err(|e| fmt!(TlsError, "{}", e))?;
                    return Ok(Some(TlsSettings::PemFile(der_certs)));
                }

                let certfile = File::open(pem_file).map_err(|io_err| {
                    fmt!(
                        TlsError,
                        concat!(
                            "Could not open tls_roots certificate authority ",
                            "file from path {:?}: {}"
                        ),
                        pem_file,
                        io_err
                    )
                })?;

                let der_certs = CertificateDer::pem_reader_iter(certfile)
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(|io_err| {
                        fmt!(
                            TlsError,
                            concat!(
                                "Could not read certificate authority ",
                                "file from path {:?}: {}"
                            ),
                            pem_file,
                            io_err
                        )
                    })?;
                TlsSettings::PemFile(der_certs)
            }
        }))
    }
}

/// The rustls server name for a URI authority host.
///
/// `http::uri::Authority::host()` keeps the brackets of an IPv6 literal
/// (`[::1]`), which rustls parses as neither a DNS name nor an IP address, so
/// every HTTPS request to an IPv6-literal host failed before the handshake.
/// Strip them so the certificate is verified against the IP address.
#[cfg(feature = "_oidc")]
pub(crate) fn server_name_for_uri_host(
    host: &str,
) -> std::result::Result<rustls_pki_types::ServerName<'static>, rustls_pki_types::InvalidDnsNameError>
{
    let host = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    rustls_pki_types::ServerName::try_from(host).map(|name| name.to_owned())
}

#[cfg(any(
    feature = "_sender-tcp",
    feature = "_sender-http",
    feature = "_sender-qwp-ws",
    feature = "_oidc"
))]
pub(crate) fn configure_tls(tls: TlsSettings) -> Result<Arc<rustls::ClientConfig>> {
    let mut root_store = RootCertStore::empty();

    #[cfg(feature = "insecure-skip-verify")]
    let mut verify_hostname = true;

    match tls {
        #[cfg(feature = "tls-webpki-certs")]
        TlsSettings::WebpkiRoots => add_webpki_roots(&mut root_store),

        #[cfg(feature = "tls-native-certs")]
        TlsSettings::OsRoots => add_os_roots(&mut root_store)?,

        #[cfg(all(feature = "tls-webpki-certs", feature = "tls-native-certs"))]
        TlsSettings::WebpkiAndOsRoots => {
            add_webpki_roots(&mut root_store);
            add_os_roots(&mut root_store)?;
        }

        TlsSettings::PemFile(der_certs) => {
            root_store.add_parsable_certificates(der_certs);
        }

        #[cfg(feature = "insecure-skip-verify")]
        TlsSettings::SkipVerify => {
            verify_hostname = false;
        }
    }

    #[cfg_attr(
        not(any(feature = "tls-key-log", feature = "insecure-skip-verify")),
        allow(unused_mut)
    )]
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    #[cfg(feature = "tls-key-log")]
    {
        config.key_log = Arc::new(rustls::KeyLogFile::new());
    }

    #[cfg(feature = "insecure-skip-verify")]
    if !verify_hostname {
        config
            .dangerous()
            .set_certificate_verifier(Arc::new(danger::NoCertificateVerification {}));
    }

    Ok(Arc::new(config))
}

#[cfg(all(test, feature = "_oidc"))]
mod tests {
    use super::server_name_for_uri_host;
    use rustls_pki_types::ServerName;
    use std::net::{IpAddr, Ipv6Addr};

    #[test]
    fn server_name_strips_ipv6_literal_brackets() {
        let name = server_name_for_uri_host("[::1]").unwrap();
        assert_eq!(
            name,
            ServerName::IpAddress(IpAddr::V6(Ipv6Addr::LOCALHOST).into())
        );
    }

    #[test]
    fn server_name_keeps_dns_and_ipv4_hosts() {
        assert!(matches!(
            server_name_for_uri_host("localhost").unwrap(),
            ServerName::DnsName(_)
        ));
        assert!(matches!(
            server_name_for_uri_host("127.0.0.1").unwrap(),
            ServerName::IpAddress(_)
        ));
        assert!(server_name_for_uri_host("[not an ip]").is_err());
    }
}
