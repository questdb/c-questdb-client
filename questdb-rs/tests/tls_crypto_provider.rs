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

//! TLS runs on the rustls `CryptoProvider` that the application installed
//! as the process default, rather than on the crypto feature's provider,
//! and one without a post-quantum key exchange group is warned about once.
//!
//! A test binary of its own: the process default can be installed only
//! once, and it would change the key exchange the other TLS tests pin.
//! `log::set_logger` is process-wide, too.

#![cfg(all(feature = "sync-sender-tcp", feature = "aws-lc-crypto"))]

use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use questdb::ingress::{Protocol, SenderBuilder};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::server::ServerConnection;
use rustls::{NamedGroup, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

fn certs_dir() -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.push("tls_certs");
    p
}

/// The warnings that the client logged.
static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct WarningRecorder;

impl log::Log for WarningRecorder {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::Level::Warn && metadata.target().starts_with("questdb")
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            WARNINGS.lock().unwrap().push(record.args().to_string());
        }
    }

    fn flush(&self) {}
}

static LOGGER: WarningRecorder = WarningRecorder;

#[test]
fn tls_runs_on_the_installed_default_crypto_provider() {
    log::set_logger(&LOGGER).expect("set the logger");
    log::set_max_level(log::LevelFilter::Warn);

    // P-256 only: the feature's provider lists it last, after X25519MLKEM768.
    CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::SECP256R1],
        ..aws_lc_rs::default_provider()
    }
    .install_default()
    .expect("install the process-default crypto provider");

    // The server supports every group of the feature's provider.
    let dir = certs_dir();
    let cert_chain = CertificateDer::pem_file_iter(dir.join("server.crt"))
        .expect("open server.crt")
        .collect::<Result<Vec<_>, _>>()
        .expect("parse server.crt");
    let key = PrivateKeyDer::from_pem_file(dir.join("server.key")).expect("load server.key");
    let server_config = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("crypto provider supports TLS 1.2 and 1.3")
            .with_no_client_auth()
            .with_single_cert(cert_chain, key)
            .expect("build ServerConfig"),
    );

    // The ILP/TCP sender resolves `localhost` to IPv4 only.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
    let port = listener.local_addr().expect("local_addr").port();
    // One handshake per sender.
    let server = thread::spawn(move || {
        let mut groups = Vec::new();
        for _ in 0..2 {
            let (mut tcp, _) = listener.accept().expect("accept");
            tcp.set_read_timeout(Some(Duration::from_secs(10)))
                .expect("set read timeout");
            let mut conn =
                ServerConnection::new(Arc::clone(&server_config)).expect("ServerConnection");
            while conn.is_handshaking() {
                conn.complete_io(&mut tcp).expect("TLS handshake");
            }
            groups.push(
                conn.negotiated_key_exchange_group()
                    .map(|group| group.name()),
            );
        }
        groups
    });

    let _senders: Vec<_> = (0..2)
        .map(|_| {
            SenderBuilder::new(Protocol::Tcps, "localhost", port)
                .tls_roots(dir.join("server_rootCA.pem"))
                .expect("tls_roots")
                .build()
                .expect("TLS connect")
        })
        .collect();
    assert_eq!(
        server.join().unwrap(),
        [Some(NamedGroup::secp256r1), Some(NamedGroup::secp256r1)]
    );

    // The installed provider offers no post-quantum group: one warning for
    // the process, not one per connection.
    let warnings = WARNINGS.lock().unwrap();
    assert_eq!(warnings.len(), 1, "{warnings:#?}");
    assert!(
        warnings[0].contains("TLS connections offer no post-quantum key exchange"),
        "{}",
        warnings[0]
    );
    assert!(
        warnings[0].contains("install rustls::crypto::aws_lc_rs::default_provider()"),
        "{}",
        warnings[0]
    );
}
