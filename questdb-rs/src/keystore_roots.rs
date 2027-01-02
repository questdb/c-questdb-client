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

//! Java KeyStore (JKS) / PKCS#12 truststore loader for `tls_roots` +
//! `tls_roots_password` parity with the Java client.
//!
//! Used by the QWP transports (egress reader + qwp-ws ingress sender)
//! to load the same trust-store shape the Java reference accepts —
//! `KeyStore.getInstance("JKS")` on the Java side, with the password
//! unlocking the file. ILP/TCP and ILP/HTTP keep their PEM-only
//! posture; rustls reads unencrypted PEM directly without a password.
//!
//! Format detection is by file magic: `0xFEEDFEED` -> JKS,
//! ASN.1 SEQUENCE (`0x30`) -> PKCS#12. Anything else is rejected with
//! a diagnostic naming both expected magics.
//!
//! Only **trusted certificate entries** are extracted. Any private-key
//! entries the file might also contain are ignored: this is a *trust
//! store*, not a client-identity store. (Java's reference path
//! likewise feeds the loaded `KeyStore` straight to
//! `TrustManagerFactory`.) DER bytes flow through to
//! `rustls::RootCertStore::add_parsable_certificates`, mirroring the
//! PEM path.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use rustls_pki_types::CertificateDer;
use zeroize::Zeroizing;

/// Upper bound on truststore size (8 MiB), matching the bounded TLS root cap.
pub(crate) const MAX_TRUSTSTORE_BYTES: usize = 8 * 1024 * 1024;

/// Outcome of [`load_truststore_certs`] and [`load_truststore_certs_from_bytes`]:
/// DER-encoded trusted root certificates, ready for
/// `RootCertStore::add_parsable_certificates`.
pub(crate) type LoadedCerts = Vec<CertificateDer<'static>>;

/// Error returned by the loader. Raw file paths are never stored or formatted
/// so diagnostics remain safe to surface in logs and FFI errors.
#[derive(Debug)]
pub(crate) struct KeystoreError {
    pub kind: KeystoreErrorKind,
}

#[derive(Debug)]
pub(crate) enum KeystoreErrorKind {
    /// Failed to open or read the file (path missing, permission, etc).
    Io(std::io::Error),
    /// Input exceeded [`MAX_TRUSTSTORE_BYTES`].
    TooLarge { max_bytes: usize },
    /// First bytes are neither `0xFEEDFEED` (JKS) nor `0x30` (PKCS#12).
    UnknownFormat,
    /// JKS magic matched but parsing failed (bad password, truncated
    /// file, unsupported entry version, etc).
    JksParse(String),
    /// PKCS#12 magic matched but parsing failed.
    Pkcs12Parse(String),
    /// The keystore parsed cleanly but had no trusted-certificate
    /// entries — i.e. it's a key store, not a trust store. A
    /// no-cert trust store is functionally identical to no `tls_roots`
    /// at all, so callers get a config-shaped error rather than a
    /// silent empty `RootCertStore`.
    NoTrustedCerts,
}

impl std::fmt::Display for KeystoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.kind {
            KeystoreErrorKind::Io(e) => {
                write!(f, "Could not open tls_roots: {}", e)
            }
            KeystoreErrorKind::TooLarge { max_bytes } => write!(
                f,
                "tls_roots exceeds maximum supported size of {} bytes",
                max_bytes
            ),
            KeystoreErrorKind::UnknownFormat => write!(
                f,
                "tls_roots is not a recognised keystore (expected JKS magic 0xFEEDFEED \
                 or PKCS#12 ASN.1 SEQUENCE prefix 0x30)"
            ),
            KeystoreErrorKind::JksParse(msg) => write!(
                f,
                "Failed to parse JKS tls_roots: {} \
                 (wrong password, truncated, or unsupported version?)",
                msg
            ),
            KeystoreErrorKind::Pkcs12Parse(msg) => write!(
                f,
                "Failed to parse PKCS#12 tls_roots: {} \
                 (wrong password, truncated, or unsupported algorithm?)",
                msg
            ),
            KeystoreErrorKind::NoTrustedCerts => write!(
                f,
                "tls_roots contains no trusted-certificate entries - \
                 a trust store with only private keys is not usable"
            ),
        }
    }
}

/// Load all trusted-certificate entries from a bounded in-memory JKS or PKCS#12
/// truststore slice, returning their DER bytes.
///
/// Auto-detects the format by the first 4 bytes:
/// - `0xFEEDFEED` (big-endian): JKS — parsed via `jks` crate.
/// - `0x30`: ASN.1 SEQUENCE — PKCS#12, parsed via `p12-keystore`.
///
/// Rejects slices larger than [`MAX_TRUSTSTORE_BYTES`]. Private-key entries are
/// ignored; only trusted-certificate entries are returned.
pub(crate) fn load_truststore_certs_from_bytes(
    data: &[u8],
    password: &str,
) -> std::result::Result<LoadedCerts, KeystoreError> {
    if data.len() > MAX_TRUSTSTORE_BYTES {
        return Err(KeystoreError {
            kind: KeystoreErrorKind::TooLarge {
                max_bytes: MAX_TRUSTSTORE_BYTES,
            },
        });
    }

    if data.len() < 4 {
        return Err(KeystoreError {
            kind: KeystoreErrorKind::UnknownFormat,
        });
    }

    let magic = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let certs = if magic == 0xFEED_FEED {
        load_jks(data, password)?
    } else if data[0] == 0x30 {
        load_pkcs12(data, password)?
    } else {
        return Err(KeystoreError {
            kind: KeystoreErrorKind::UnknownFormat,
        });
    };

    if certs.is_empty() {
        return Err(KeystoreError {
            kind: KeystoreErrorKind::NoTrustedCerts,
        });
    }
    Ok(certs)
}

/// Appends `src` to `buf` without letting `Vec` reallocate and free an unzeroized backing buffer.
fn append_zeroizing(buf: &mut Zeroizing<Vec<u8>>, src: &[u8], max_bytes: usize) {
    let required = buf.len().saturating_add(src.len());
    if required > buf.capacity() {
        let new_cap = buf
            .capacity()
            .saturating_mul(2)
            .min(max_bytes)
            .max(required);
        let mut grown = Zeroizing::new(Vec::with_capacity(new_cap));
        grown.extend_from_slice(buf);
        grown.extend_from_slice(src);
        // Replacing `*buf` drops the previous `Zeroizing<Vec<u8>>`, zeroing its bytes before free.
        *buf = grown;
    } else {
        buf.extend_from_slice(src);
    }
}

/// Load all trusted-certificate entries from a JKS or PKCS#12
/// keystore file, returning their DER bytes.
///
/// Reads at most [`MAX_TRUSTSTORE_BYTES`] into a zeroizing buffer without
/// leaving unzeroized copies across reallocations before delegating to
/// [`load_truststore_certs_from_bytes`].
pub(crate) fn load_truststore_certs(
    path: &Path,
    password: &str,
) -> std::result::Result<LoadedCerts, KeystoreError> {
    let file = File::open(path).map_err(|e| KeystoreError {
        kind: KeystoreErrorKind::Io(e),
    })?;
    let initial_cap = file
        .metadata()
        .ok()
        .and_then(|meta| usize::try_from(meta.len()).ok())
        .unwrap_or(0)
        .min(MAX_TRUSTSTORE_BYTES)
        .min(64 * 1024);
    let mut buf = Zeroizing::new(Vec::with_capacity(initial_cap));
    let mut chunk = Zeroizing::new([0u8; 8192]);
    let limit = (MAX_TRUSTSTORE_BYTES as u64).saturating_add(1);
    let mut reader = file.take(limit);

    loop {
        match reader.read(&mut chunk[..]) {
            Ok(0) => break,
            Ok(n) => {
                let next_len = buf.len().checked_add(n).ok_or(KeystoreError {
                    kind: KeystoreErrorKind::TooLarge {
                        max_bytes: MAX_TRUSTSTORE_BYTES,
                    },
                })?;
                if next_len > MAX_TRUSTSTORE_BYTES {
                    return Err(KeystoreError {
                        kind: KeystoreErrorKind::TooLarge {
                            max_bytes: MAX_TRUSTSTORE_BYTES,
                        },
                    });
                }
                append_zeroizing(&mut buf, &chunk[..n], MAX_TRUSTSTORE_BYTES);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(KeystoreError {
                    kind: KeystoreErrorKind::Io(e),
                });
            }
        }
    }

    load_truststore_certs_from_bytes(&buf, password)
}

fn load_jks(data: &[u8], password: &str) -> std::result::Result<LoadedCerts, KeystoreError> {
    let mut ks = jks::KeyStore::new();
    ks.load(data, password.as_bytes())
        .map_err(|e| KeystoreError {
            kind: KeystoreErrorKind::JksParse(e.to_string()),
        })?;

    let mut out = Vec::new();
    for alias in ks.aliases() {
        if !ks.is_trusted_certificate_entry(&alias) {
            continue;
        }
        let entry = ks
            .get_trusted_certificate_entry(&alias)
            .map_err(|e| KeystoreError {
                kind: KeystoreErrorKind::JksParse(e.to_string()),
            })?;
        out.push(CertificateDer::from(entry.certificate.content));
    }
    Ok(out)
}

fn load_pkcs12(data: &[u8], password: &str) -> std::result::Result<LoadedCerts, KeystoreError> {
    let ks = p12_keystore::KeyStore::from_pkcs12(data, password).map_err(|e| KeystoreError {
        kind: KeystoreErrorKind::Pkcs12Parse(e.to_string()),
    })?;

    let mut out = Vec::new();
    for (_alias, entry) in ks.entries() {
        if let p12_keystore::KeyStoreEntry::Certificate(cert) = entry {
            out.push(CertificateDer::from(cert.as_der().to_vec()));
        }
        // PrivateKeyChain / Secret entries: we're a trust store
        // loader, so ignore them (the Java reference does the same
        // by feeding the KeyStore to TrustManagerFactory, which
        // surfaces only the trusted-cert aliases).
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn missing_file() {
        let err = load_truststore_certs(Path::new("/no/such/file"), "x").unwrap_err();
        assert!(matches!(err.kind, KeystoreErrorKind::Io(_)));
    }

    #[test]
    fn empty_file_is_unknown_format() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("empty.bin");
        std::fs::File::create(&path).unwrap();
        let err = load_truststore_certs(&path, "x").unwrap_err();
        assert!(matches!(err.kind, KeystoreErrorKind::UnknownFormat));
    }

    #[test]
    fn random_bytes_are_unknown_format() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("garbage.bin");
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(&[0x12, 0x34, 0x56, 0x78, 0x9a]).unwrap();
        let err = load_truststore_certs(&path, "x").unwrap_err();
        assert!(matches!(err.kind, KeystoreErrorKind::UnknownFormat));
    }

    #[test]
    fn jks_magic_but_garbage_body_is_jks_parse_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.jks");
        let mut f = std::fs::File::create(&path).unwrap();
        // FEEDFEED magic + garbage that fails further parsing or the
        // HMAC verify with this password.
        f.write_all(&[
            0xFE, 0xED, 0xFE, 0xED, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        ])
        .unwrap();
        let err = load_truststore_certs(&path, "wrong").unwrap_err();
        assert!(
            matches!(err.kind, KeystoreErrorKind::JksParse(_)),
            "got: {:?}",
            err.kind
        );
    }

    // Round-trip a real CA cert through a synthetic JKS trust store
    // and confirm we recover the same DER bytes. The fixture is built
    // in-process via the `jks` crate so the test doesn't depend on a
    // pre-baked binary file checked into the repo.
    #[test]
    fn jks_truststore_round_trip() {
        use rustls_pki_types::CertificateDer;
        use rustls_pki_types::pem::PemObject;

        // Read the repo's CA fixture (PEM) and pick the first cert.
        let mut ca_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        ca_path.pop();
        ca_path.push("tls_certs");
        ca_path.push("server_rootCA.pem");
        let pem_bytes = std::fs::read(&ca_path).unwrap();
        let mut der_iter = CertificateDer::pem_slice_iter(&pem_bytes);
        let ca_der = der_iter.next().unwrap().unwrap();
        let ca_der_bytes: Vec<u8> = ca_der.as_ref().to_vec();

        // Build an in-memory JKS keystore with that one trusted entry.
        let mut ks = jks::KeyStore::new();
        ks.set_trusted_certificate_entry(
            "ca",
            jks::TrustedCertificateEntry {
                creation_time: std::time::SystemTime::now(),
                certificate: jks::Certificate {
                    cert_type: "X.509".to_string(),
                    content: ca_der_bytes.clone(),
                },
            },
        )
        .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trust.jks");
        let mut out = std::fs::File::create(&path).unwrap();
        ks.store(&mut out, b"changeit").unwrap();
        drop(out);

        // Wrong password must surface as JksParse (HMAC mismatch),
        // not as a silent "no certs".
        let err = load_truststore_certs(&path, "wrong").unwrap_err();
        assert!(
            matches!(err.kind, KeystoreErrorKind::JksParse(_)),
            "got: {:?}",
            err.kind
        );

        // Correct password recovers the same DER bytes.
        let certs = load_truststore_certs(&path, "changeit").unwrap();
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].as_ref(), ca_der_bytes.as_slice());

        // Bounded slice loader matches file loader identically.
        let raw = std::fs::read(&path).unwrap();
        let slice_certs = load_truststore_certs_from_bytes(&raw, "changeit").unwrap();
        assert_eq!(slice_certs.len(), 1);
        assert_eq!(slice_certs[0].as_ref(), ca_der_bytes.as_slice());
    }

    #[test]
    fn pkcs12_truststore_round_trip_and_path_redaction() {
        use rustls_pki_types::CertificateDer;
        use rustls_pki_types::pem::PemObject;

        let mut ca_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        ca_path.pop();
        ca_path.push("tls_certs");
        ca_path.push("server_rootCA.pem");
        let pem_bytes = std::fs::read(&ca_path).unwrap();
        let ca_der = CertificateDer::pem_slice_iter(&pem_bytes)
            .next()
            .unwrap()
            .unwrap();
        let ca_der_bytes: Vec<u8> = ca_der.as_ref().to_vec();

        let mut ks = p12_keystore::KeyStore::new();
        let p12_cert = p12_keystore::Certificate::from_der(&ca_der_bytes).unwrap();
        ks.add_entry("ca", p12_keystore::KeyStoreEntry::Certificate(p12_cert));
        let p12_bytes = ks.writer("p12secret").write().unwrap();

        let certs = load_truststore_certs_from_bytes(&p12_bytes, "p12secret").unwrap();
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].as_ref(), ca_der_bytes.as_slice());

        let dir = tempfile::tempdir().unwrap();
        let secret_dir = dir.path().join("tenant-secret-42");
        std::fs::create_dir_all(&secret_dir).unwrap();
        let p12_path = secret_dir.join("prod-truststore.p12");
        std::fs::write(&p12_path, &p12_bytes).unwrap();

        let err = load_truststore_certs(&p12_path, "wrong-pwd").unwrap_err();
        assert!(matches!(err.kind, KeystoreErrorKind::Pkcs12Parse(_)));
        let display = err.to_string();
        let debug = format!("{err:?}");
        assert!(!display.contains("tenant-secret-42"), "{display}");
        assert!(!display.contains("prod-truststore.p12"), "{display}");
        assert!(!display.contains("wrong-pwd"), "{display}");
        assert!(!debug.contains("tenant-secret-42"), "{debug}");
    }

    #[test]
    fn errors_redact_paths_across_pem_jks_missing_and_empty_keystores() {
        let dir = tempfile::tempdir().unwrap();
        let secret_dir = dir.path().join("private-vault-99");
        std::fs::create_dir_all(&secret_dir).unwrap();

        // Missing file
        let missing = secret_dir.join("missing.jks");
        let err = load_truststore_certs(&missing, "pwd").unwrap_err();
        assert!(matches!(err.kind, KeystoreErrorKind::Io(_)));
        assert!(!err.to_string().contains("private-vault-99"), "{err}");
        assert!(!err.to_string().contains("missing.jks"), "{err}");

        // PEM file passed to keystore loader -> UnknownFormat, path redacted
        let pem_path = secret_dir.join("roots.pem");
        std::fs::write(
            &pem_path,
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let err = load_truststore_certs(&pem_path, "pwd").unwrap_err();
        assert!(matches!(err.kind, KeystoreErrorKind::UnknownFormat));
        assert!(!err.to_string().contains("private-vault-99"), "{err}");
        assert!(!err.to_string().contains("roots.pem"), "{err}");

        // Bad JKS file -> JksParse, path redacted
        let jks_path = secret_dir.join("corrupt.jks");
        std::fs::write(
            &jks_path,
            [
                0xFE, 0xED, 0xFE, 0xED, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
            ],
        )
        .unwrap();
        let err = load_truststore_certs(&jks_path, "pwd").unwrap_err();
        assert!(matches!(err.kind, KeystoreErrorKind::JksParse(_)));
        assert!(!err.to_string().contains("private-vault-99"), "{err}");
        assert!(!err.to_string().contains("corrupt.jks"), "{err}");

        // Empty JKS (no trusted certificates) -> NoTrustedCerts, path redacted
        let empty_ks = jks::KeyStore::new();
        let empty_jks_path = secret_dir.join("empty-trust.jks");
        {
            let mut out = std::fs::File::create(&empty_jks_path).unwrap();
            empty_ks.store(&mut out, b"changeit").unwrap();
        }
        let err = load_truststore_certs(&empty_jks_path, "changeit").unwrap_err();
        assert!(matches!(err.kind, KeystoreErrorKind::NoTrustedCerts));
        assert!(!err.to_string().contains("private-vault-99"), "{err}");
        assert!(!err.to_string().contains("empty-trust.jks"), "{err}");
    }

    #[test]
    fn bounded_slice_loader_rejects_oversized_input() {
        let oversized = vec![0x30u8; MAX_TRUSTSTORE_BYTES + 1];
        let err = load_truststore_certs_from_bytes(&oversized, "x").unwrap_err();
        assert!(matches!(
            err.kind,
            KeystoreErrorKind::TooLarge {
                max_bytes: MAX_TRUSTSTORE_BYTES
            }
        ));
    }

    #[test]
    fn on_disk_oversized_file_rejected_as_too_large_with_path_redacted() {
        let dir = tempfile::tempdir().unwrap();
        let secret_dir = dir.path().join("oversized-vault-secret");
        std::fs::create_dir_all(&secret_dir).unwrap();
        let oversized_path = secret_dir.join("huge.p12");
        let file = std::fs::File::create(&oversized_path).unwrap();
        file.set_len((MAX_TRUSTSTORE_BYTES as u64) + 1).unwrap();

        let err = load_truststore_certs(&oversized_path, "x").unwrap_err();
        assert!(
            matches!(
                err.kind,
                KeystoreErrorKind::TooLarge {
                    max_bytes: MAX_TRUSTSTORE_BYTES
                }
            ),
            "got: {:?}",
            err.kind
        );
        let msg = err.to_string();
        assert!(!msg.contains("oversized-vault-secret"), "{msg}");
        assert!(!msg.contains("huge.p12"), "{msg}");
    }

    #[test]
    fn append_zeroizing_grows_without_losing_bytes() {
        let mut buf = Zeroizing::new(Vec::with_capacity(4));
        let mut expected = Vec::new();
        for i in 0u8..32 {
            let chunk = [i; 7];
            append_zeroizing(&mut buf, &chunk, 256);
            expected.extend_from_slice(&chunk);
            assert!(buf.capacity() <= 256);
        }
        assert_eq!(buf.as_slice(), expected.as_slice());
    }
}
