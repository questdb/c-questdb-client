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

//! Shared TLS peer identity and outside-lock zero-restart TLS reloaders for
//! coordinator (`:9093`) and QuestDB data-plane connections.

use std::fmt::{Debug, Formatter};
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
};
use zeroize::{Zeroize, Zeroizing};

use crate::discovery::abort::LookupAbortHandle;
use crate::discovery::types::{DiscoveryTlsPaths, DiscoveryWarnEvent, warn_discovery_throttled};
use crate::discovery::x509::select_x_questdb_identity;
use crate::error::{Error, ErrorCode, Result};
use crate::ingress::CertificateAuthority;
use crate::tls_crypto::sha256;

// Seam 3 re-export alongside `TlsRootsReloader`.
#[allow(unused_imports)]
pub(crate) use crate::discovery::types::TlsPeerName;

/// Maximum size of a certificate or private-key PEM file (1 MiB).
pub(crate) const MAX_CERT_OR_KEY_FILE_BYTES: usize = 1024 * 1024;
/// Maximum size of a CA bundle or JKS/PKCS#12 truststore file (8 MiB).
pub(crate) const MAX_ROOTS_FILE_BYTES: usize = 8 * 1024 * 1024;
/// Single retry delay for transient rotation windows (missing, empty, parse, or pair mismatch).
const RELOAD_RETRY_DELAY: Duration = Duration::from_millis(50);
/// Startup budget for initial TLS reloader construction: large enough for the
/// single `RELOAD_RETRY_DELAY` sleep plus the second file read even under CI
/// scheduler jitter, while keeping startup strictly bounded.
const STARTUP_RELOAD_BUDGET: Duration = Duration::from_millis(500);

fn tls_err(msg: impl Into<String>, coordinator: bool) -> Error {
    let err = Error::new(ErrorCode::TlsError, msg);
    if coordinator {
        err.with_coordinator_tls_error()
    } else {
        err
    }
}

#[derive(Debug)]
enum ReloadError {
    /// Transient error during rotation (missing, empty, parse failure, or cert/key mismatch).
    Retryable(Error),
    /// Non-retryable error (non-regular file, device prefix, oversized, world-writable key,
    /// multi-key PEM, or invalid configuration).
    Fatal(Error),
}

/// Returns `true` if `raw` starts with a Windows device, named-pipe, or GLOBALROOT prefix
/// (case-insensitive, with `/` and `\` treated identically).
#[cfg(any(windows, test))]
fn is_windows_device_path(raw: &str) -> bool {
    let normalized: String = raw
        .chars()
        .map(|c| {
            if c == '/' {
                '\\'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect();
    normalized == r"\\."
        || normalized.starts_with(r"\\.\")
        || normalized == r"\\?\pipe"
        || normalized.starts_with(r"\\?\pipe\")
        || normalized == r"\\?\globalroot"
        || normalized.starts_with(r"\\?\globalroot\")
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

/// RAII guard that zeroes a decoded `PrivateKeyDer<'static>` on drop unless ownership is
/// transferred to rustls via [`Self::take`].
struct ZeroizeKeyOnDrop(Option<PrivateKeyDer<'static>>);

impl ZeroizeKeyOnDrop {
    fn new(key: PrivateKeyDer<'static>) -> Self {
        Self(Some(key))
    }

    fn take(&mut self) -> Option<PrivateKeyDer<'static>> {
        self.0.take()
    }
}

impl Drop for ZeroizeKeyOnDrop {
    fn drop(&mut self) {
        if let Some(mut key) = self.0.take() {
            key.zeroize();
        }
    }
}

/// Parses a single PEM-encoded private key (`PRIVATE KEY`, `RSA PRIVATE KEY`,
/// or `EC PRIVATE KEY`) while storing both the intermediate Base64 body and the
/// decoded DER bytes inside [`Zeroizing`] buffers so every temporary copy of
/// key material is scrubbed on both success and error paths.
fn parse_single_private_key_pem_zeroizing(
    key_bytes: &[u8],
) -> std::result::Result<ZeroizeKeyOnDrop, ReloadError> {
    const BEGIN_PREFIX: &[u8] = b"-----BEGIN ";
    const END_PREFIX: &[u8] = b"-----END ";
    const BOUNDARY_SUFFIX: &[u8] = b"-----";

    let parse_err = || {
        ReloadError::Retryable(tls_err(
            "failed to parse PEM private key in discovery_tls_key",
            true,
        ))
    };

    let mut found: Option<ZeroizeKeyOnDrop> = None;
    let mut lines = key_bytes.split(|&b| b == b'\n');

    while let Some(raw_line) = lines.next() {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let Some(rest) = line.strip_prefix(BEGIN_PREFIX) else {
            continue;
        };
        let Some(label) = rest.strip_suffix(BOUNDARY_SUFFIX) else {
            return Err(parse_err());
        };
        if label.is_empty() {
            return Err(parse_err());
        }

        // Pre-allocate to the upper bound so `b64_buf` never reallocates and
        // leaves an unzeroized intermediate copy on the heap.
        let mut b64_buf = Zeroizing::new(Vec::with_capacity(key_bytes.len()));
        let mut closed = false;
        for body_raw in lines.by_ref() {
            let body_line = body_raw.strip_suffix(b"\r").unwrap_or(body_raw);
            if let Some(end_rest) = body_line.strip_prefix(END_PREFIX) {
                if let Some(end_label) = end_rest.strip_suffix(BOUNDARY_SUFFIX)
                    && end_label == label
                {
                    closed = true;
                    break;
                }
                return Err(parse_err());
            }
            for &b in body_line {
                if !matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                    b64_buf.push(b);
                }
            }
        }
        if !closed || b64_buf.is_empty() {
            return Err(parse_err());
        }

        let max_decoded = (b64_buf.len() / 4).saturating_mul(3).saturating_add(3);
        let mut der_buf = Zeroizing::new(vec![0u8; max_decoded]);
        let decoded_len = Base64::decode(&b64_buf, &mut der_buf)
            .map_err(|_| parse_err())?
            .len();
        der_buf.truncate(decoded_len);
        if der_buf.is_empty() {
            return Err(parse_err());
        }

        let key = match label {
            b"PRIVATE KEY" => {
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(std::mem::take(&mut *der_buf)))
            }
            b"RSA PRIVATE KEY" => {
                PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(std::mem::take(&mut *der_buf)))
            }
            b"EC PRIVATE KEY" => {
                PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(std::mem::take(&mut *der_buf)))
            }
            _ => continue,
        };

        if found.is_some() {
            let _scrub = ZeroizeKeyOnDrop::new(key);
            return Err(ReloadError::Fatal(tls_err(
                "discovery_tls_key must contain exactly one private key",
                true,
            )));
        }
        found = Some(ZeroizeKeyOnDrop::new(key));
    }

    found.ok_or_else(|| {
        ReloadError::Retryable(tls_err(
            "discovery_tls_key contains no PEM private key",
            true,
        ))
    })
}

/// Opens a symlink-following regular file safely without blocking on FIFOs or Windows devices
/// and reads at most `max_bytes` into a zeroizing buffer.
fn read_bounded_regular_file(
    path: &Path,
    max_bytes: usize,
    label: &str,
    check_unix_key_mode: bool,
    coordinator: bool,
) -> std::result::Result<Zeroizing<Vec<u8>>, ReloadError> {
    #[cfg(windows)]
    {
        let lossy = path.to_string_lossy();
        if is_windows_device_path(&lossy) {
            return Err(ReloadError::Fatal(tls_err(
                format!("{label} must be a regular disk file, not a device or pipe path"),
                coordinator,
            )));
        }
    }

    let file = open_nonblocking_disk_file(path, label, coordinator)?;
    let meta = file.metadata().map_err(|e| {
        ReloadError::Fatal(tls_err(
            format!("could not inspect metadata for {label}: {e}"),
            coordinator,
        ))
    })?;

    if !meta.is_file() {
        return Err(ReloadError::Fatal(tls_err(
            format!("{label} must be a regular file"),
            coordinator,
        )));
    }

    #[cfg(unix)]
    if check_unix_key_mode {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o002) != 0 {
            return Err(ReloadError::Fatal(tls_err(
                format!(
                    "{label} file is world-writable; restrict permissions (for example chmod 0600)"
                ),
                coordinator,
            )));
        }
        if (mode & 0o077) != 0 {
            warn_discovery_throttled(
                DiscoveryWarnEvent::KeyPermissions,
                "discovery_tls_key file is group- or other-readable; restrict permissions (for example chmod 0600)",
            );
        }
    }
    #[cfg(not(unix))]
    let _ = check_unix_key_mode;

    if meta.len() > max_bytes as u64 {
        return Err(ReloadError::Fatal(tls_err(
            format!("{label} exceeds maximum size of {max_bytes} bytes"),
            coordinator,
        )));
    }

    let initial_cap = usize::try_from(meta.len())
        .unwrap_or(max_bytes)
        .min(max_bytes)
        .min(64 * 1024);
    let mut data = Zeroizing::new(Vec::with_capacity(initial_cap));
    let mut chunk = Zeroizing::new([0u8; 8192]);
    let limit = (max_bytes as u64).saturating_add(1);
    let mut reader = file.take(limit);

    loop {
        match reader.read(&mut chunk[..]) {
            Ok(0) => break,
            Ok(n) => {
                let next_len = data.len().checked_add(n).ok_or_else(|| {
                    ReloadError::Fatal(tls_err(format!("{label} size overflow"), coordinator))
                })?;
                if next_len > max_bytes {
                    return Err(ReloadError::Fatal(tls_err(
                        format!("{label} exceeds maximum size of {max_bytes} bytes"),
                        coordinator,
                    )));
                }
                append_zeroizing(&mut data, &chunk[..n], max_bytes);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(ReloadError::Fatal(tls_err(
                    format!("failed to read {label}: {e}"),
                    coordinator,
                )));
            }
        }
    }

    if data.is_empty() {
        return Err(ReloadError::Retryable(tls_err(
            format!("{label} file is empty"),
            coordinator,
        )));
    }

    Ok(data)
}

fn open_nonblocking_disk_file(
    path: &Path,
    label: &str,
    coordinator: bool,
) -> std::result::Result<File, ReloadError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Open with O_NONBLOCK so a FIFO (or symlink to a FIFO) never blocks open(2).
        opts.custom_flags(libc::O_NONBLOCK);
    }

    let file = opts.open(path).map_err(|e| {
        let err = tls_err(format!("could not open {label}: {e}"), coordinator);
        if e.kind() == std::io::ErrorKind::NotFound {
            ReloadError::Retryable(err)
        } else {
            ReloadError::Fatal(err)
        }
    })?;

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_DISK, GetFileType};
        // SAFETY: `file` owns a valid Win32 file handle for the duration of this call.
        let file_type = unsafe { GetFileType(file.as_raw_handle() as _) };
        if file_type != FILE_TYPE_DISK {
            return Err(ReloadError::Fatal(tls_err(
                format!("{label} must be a regular disk file"),
                coordinator,
            )));
        }
    }

    Ok(file)
}

fn build_fallback_root_store(
    ca: CertificateAuthority,
    coordinator: bool,
) -> std::result::Result<RootCertStore, ReloadError> {
    let mut root_store = RootCertStore::empty();
    match ca {
        #[cfg(feature = "tls-webpki-certs")]
        CertificateAuthority::WebpkiRoots => {
            root_store
                .roots
                .extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        #[cfg(feature = "tls-native-certs")]
        CertificateAuthority::OsRoots => {
            add_os_native_roots(&mut root_store, coordinator)?;
        }
        #[cfg(all(feature = "tls-webpki-certs", feature = "tls-native-certs"))]
        CertificateAuthority::WebpkiAndOsRoots => {
            root_store
                .roots
                .extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            add_os_native_roots(&mut root_store, coordinator)?;
        }
        CertificateAuthority::PemFile => {
            return Err(ReloadError::Fatal(tls_err(
                "tls_ca=pem_file requires an explicit CA roots file path",
                coordinator,
            )));
        }
    }
    Ok(root_store)
}

#[cfg(feature = "tls-native-certs")]
fn format_native_cert_error(err: &rustls_native_certs::Error) -> String {
    match &err.kind {
        rustls_native_certs::ErrorKind::Io { inner, .. } => {
            format!("{}: {}", err.context, inner)
        }
        rustls_native_certs::ErrorKind::Os(inner) => format!("{}: {}", err.context, inner),
        rustls_native_certs::ErrorKind::Pem(inner) => format!("{}: {}", err.context, inner),
        _ => err.context.to_string(),
    }
}

#[cfg(feature = "tls-native-certs")]
fn add_os_native_roots(
    root_store: &mut RootCertStore,
    coordinator: bool,
) -> std::result::Result<(), ReloadError> {
    let res = rustls_native_certs::load_native_certs();
    if !res.errors.is_empty() {
        return Err(ReloadError::Fatal(tls_err(
            format!(
                "could not load OS native TLS certificates: {}",
                res.errors
                    .iter()
                    .map(format_native_cert_error)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            coordinator,
        )));
    }
    let total = res.certs.len();
    let (added, ignored) = root_store.add_parsable_certificates(res.certs);
    if added == 0 && ignored > 0 {
        return Err(ReloadError::Fatal(tls_err(
            format!("no valid certificates found in native root store ({total} invalid)"),
            coordinator,
        )));
    }
    Ok(())
}

/// Parses PEM CA certificates from `bytes` into a non-empty [`RootCertStore`].
///
/// Accepts mixed-validity bundles such as `[expired_CA, valid_CA]` because rustls's
/// `add_parsable_certificates` builds trust anchors without enforcing expiry, leaving
/// certificate lifetime checks to the TLS handshake.
fn load_pem_root_store(
    bytes: &[u8],
    label: &str,
    coordinator: bool,
) -> std::result::Result<RootCertStore, ReloadError> {
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(bytes) {
        let cert = item.map_err(|_| {
            ReloadError::Retryable(tls_err(
                format!("failed to parse PEM certificate in {label}"),
                coordinator,
            ))
        })?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(ReloadError::Retryable(tls_err(
            format!("{label} contains no PEM certificates"),
            coordinator,
        )));
    }

    let mut root_store = RootCertStore::empty();
    let (added, _) = root_store.add_parsable_certificates(certs);
    if added == 0 {
        return Err(ReloadError::Retryable(tls_err(
            format!("no valid CA certificates found in {label}"),
            coordinator,
        )));
    }
    Ok(root_store)
}

fn load_truststore_root_store(
    bytes: &[u8],
    password: &str,
) -> std::result::Result<RootCertStore, ReloadError> {
    #[cfg(feature = "_keystore-roots")]
    {
        let certs = crate::keystore_roots::load_truststore_certs_from_bytes(bytes, password)
            .map_err(|e| {
                let is_fatal = matches!(
                    e.kind,
                    crate::keystore_roots::KeystoreErrorKind::TooLarge { .. }
                );
                let err = tls_err(e.to_string(), false);
                if is_fatal {
                    ReloadError::Fatal(err)
                } else {
                    ReloadError::Retryable(err)
                }
            })?;
        let mut root_store = RootCertStore::empty();
        let (added, _) = root_store.add_parsable_certificates(certs);
        if added == 0 {
            return Err(ReloadError::Retryable(tls_err(
                "no valid CA certificates found in tls_roots truststore",
                false,
            )));
        }
        Ok(root_store)
    }
    #[cfg(not(feature = "_keystore-roots"))]
    {
        let _ = (bytes, password);
        Err(ReloadError::Fatal(tls_err(
            "JKS/PKCS#12 truststore loading is not enabled in this build",
            false,
        )))
    }
}

fn compute_retry_deadline_with_delay(
    now: Instant,
    deadline: Instant,
    retry_delay: Duration,
) -> Option<Instant> {
    if now >= deadline {
        return None;
    }
    Some(
        now.checked_add(retry_delay)
            .map_or(deadline, |t| t.min(deadline)),
    )
}

#[cfg(test)]
fn compute_retry_deadline(now: Instant, deadline: Instant) -> Option<Instant> {
    compute_retry_deadline_with_delay(now, deadline, RELOAD_RETRY_DELAY)
}

#[cfg(test)]
type BeforeRetryHook = Arc<dyn Fn() + Send + Sync>;

fn run_with_one_abortable_retry_inner<T>(
    deadline: Instant,
    abort: &LookupAbortHandle,
    retry_delay: Duration,
    #[cfg(test)] before_retry: Option<&(dyn Fn() + Send + Sync)>,
    mut attempt_fn: impl FnMut() -> std::result::Result<T, ReloadError>,
) -> std::result::Result<T, ReloadOutcomeErr> {
    for attempt in 0..2 {
        if abort.is_aborted() {
            return Err(ReloadOutcomeErr::Cancelled);
        }
        match attempt_fn() {
            Ok(val) => return Ok(val),
            Err(ReloadError::Fatal(err)) => return Err(ReloadOutcomeErr::Failed(err)),
            Err(ReloadError::Retryable(err)) => {
                if attempt == 0
                    && let Some(retry_until) =
                        compute_retry_deadline_with_delay(Instant::now(), deadline, retry_delay)
                {
                    #[cfg(test)]
                    if let Some(hook) = before_retry {
                        hook();
                    }
                    if abort.sleep_until(retry_until) {
                        return Err(ReloadOutcomeErr::Cancelled);
                    }
                    if Instant::now() >= deadline {
                        return Err(ReloadOutcomeErr::Failed(err));
                    }
                    continue;
                }
                return Err(ReloadOutcomeErr::Failed(err));
            }
        }
    }
    Err(ReloadOutcomeErr::Failed(Error::new(
        ErrorCode::TlsError,
        "TLS reload attempts exhausted",
    )))
}

/// Runs `attempt_fn` with at most 1 retry after an abortable `min(50 ms, remaining_budget)` sleep
/// on [`ReloadError::Retryable`], skipping the retry sleep when `deadline` has elapsed or `abort`
/// is already tripped.
fn run_with_one_abortable_retry<T>(
    deadline: Instant,
    abort: &LookupAbortHandle,
    attempt_fn: impl FnMut() -> std::result::Result<T, ReloadError>,
) -> std::result::Result<T, ReloadOutcomeErr> {
    run_with_one_abortable_retry_inner(
        deadline,
        abort,
        RELOAD_RETRY_DELAY,
        #[cfg(test)]
        None,
        attempt_fn,
    )
}

enum ReloadOutcomeErr {
    Cancelled,
    Failed(Error),
}

// ---------------------------------------------------------------------------
// Coordinator TLS 1.3 reloader (:9093)
// ---------------------------------------------------------------------------

/// Retained 32-byte SHA-256 content digests for the active coordinator TLS bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TlsBundleDigest {
    pub roots_sha256: Option<[u8; 32]>,
    pub cert_sha256: Option<[u8; 32]>,
    pub key_sha256: Option<[u8; 32]>,
}

/// Active immutable coordinator TLS 1.3 configuration and resolved `X-QuestDB-Identity`.
#[allow(dead_code)]
pub(crate) struct ActiveCoordinatorTls {
    pub client_config: Arc<ClientConfig>,
    pub identity: Option<String>,
    pub digest: TlsBundleDigest,
}

impl Debug for ActiveCoordinatorTls {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveCoordinatorTls")
            .field("identity", &self.identity.as_ref().map(|_| "<redacted>"))
            .field("digest", &self.digest)
            .finish()
    }
}

#[cfg(test)]
type ReloadMissHook = Arc<dyn Fn(u64) + Send + Sync>;

/// Outside-lock TLS 1.3 reloader for coordinator `:9093` connections (one-way TLS and mTLS).
pub(crate) struct CoordinatorTlsReloader {
    paths: DiscoveryTlsPaths,
    fallback_ca: CertificateAuthority,
    /// Serializes `(file reads, read_seq allocation)` so concurrent rotations cannot assign a
    /// higher `read_seq` to an older file snapshot. Never held across hashing, parsing, retry
    /// sleeps, or `self.active`.
    read_lock: Mutex<()>,
    read_seq: AtomicU64,
    active: Mutex<Option<(u64, Arc<ActiveCoordinatorTls>)>>,
    #[cfg(test)]
    after_fast_path_miss: Mutex<Option<ReloadMissHook>>,
    #[cfg(test)]
    retry_delay: Mutex<Option<Duration>>,
    #[cfg(test)]
    before_retry_sleep: Mutex<Option<BeforeRetryHook>>,
}

impl Debug for CoordinatorTlsReloader {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoordinatorTlsReloader")
            .field("paths", &self.paths)
            .field("fallback_ca", &self.fallback_ca)
            .finish()
    }
}

impl CoordinatorTlsReloader {
    /// Validates paths and performs the initial bounded regular-file load.
    ///
    /// Fails closed with coordinator `TlsError` (`is_coordinator_tls_error() == true`) on any
    /// startup error without echoing raw file paths or keys.
    #[allow(dead_code)]
    pub(crate) fn new(paths: DiscoveryTlsPaths, fallback_ca: CertificateAuthority) -> Result<Self> {
        Self::new_inner(
            paths,
            fallback_ca,
            #[cfg(test)]
            None,
        )
    }

    fn new_inner(
        paths: DiscoveryTlsPaths,
        fallback_ca: CertificateAuthority,
        #[cfg(test)] before_retry_sleep: Option<BeforeRetryHook>,
    ) -> Result<Self> {
        if paths.cert.is_some() != paths.key.is_some() {
            return Err(tls_err(
                "discovery_tls_cert and discovery_tls_key must be configured together",
                true,
            ));
        }
        if paths.identity.is_some() && paths.cert.is_none() {
            return Err(tls_err(
                "discovery_identity requires both discovery_tls_cert and discovery_tls_key",
                true,
            ));
        }
        let reloader = Self {
            paths,
            fallback_ca,
            read_lock: Mutex::new(()),
            read_seq: AtomicU64::new(0),
            active: Mutex::new(None),
            #[cfg(test)]
            after_fast_path_miss: Mutex::new(None),
            #[cfg(test)]
            retry_delay: Mutex::new(None),
            #[cfg(test)]
            before_retry_sleep: Mutex::new(before_retry_sleep),
        };
        let startup_deadline = Instant::now() + STARTUP_RELOAD_BUDGET;
        let abort = LookupAbortHandle::new();
        reloader.refresh(startup_deadline, &abort)?;
        Ok(reloader)
    }

    /// Reconnect check returning the active TLS 1.3 `ClientConfig` and resolved
    /// `X-QuestDB-Identity`.
    ///
    /// Executes file reads, SHA-256 hashing, PEM/key/SAN parsing, and 1 abortable
    /// `min(50 ms, remaining_budget)` retry strictly outside `self.active`. On reload failure
    /// after startup, retains the last working bundle and logs `5 s`-throttled
    /// `coord_tls_reload_failed`.
    #[allow(dead_code)]
    pub(crate) fn refresh(
        &self,
        deadline: Instant,
        abort: &LookupAbortHandle,
    ) -> Result<Arc<ActiveCoordinatorTls>> {
        if abort.is_aborted() {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "coordinator TLS reload cancelled",
            ));
        }

        // Fast path when no files are configured (one-way TLS using fallback_ca only).
        if self.paths.roots.is_none() && self.paths.cert.is_none() && self.paths.key.is_none() {
            let cached = self
                .active
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_ref()
                .map(|(_, bundle)| Arc::clone(bundle));
            if let Some(bundle) = cached {
                return Ok(bundle);
            }
        }

        #[cfg(not(test))]
        let attempt_res =
            run_with_one_abortable_retry(deadline, abort, || self.load_or_reuse_outside_lock());
        #[cfg(test)]
        let attempt_res = {
            let delay = *self
                .retry_delay
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let before_retry = self
                .before_retry_sleep
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            if delay.is_none() && before_retry.is_none() {
                run_with_one_abortable_retry(deadline, abort, || self.load_or_reuse_outside_lock())
            } else {
                run_with_one_abortable_retry_inner(
                    deadline,
                    abort,
                    delay.unwrap_or(RELOAD_RETRY_DELAY),
                    before_retry.as_deref(),
                    || self.load_or_reuse_outside_lock(),
                )
            }
        };
        match attempt_res {
            Ok(bundle) => Ok(bundle),
            Err(ReloadOutcomeErr::Cancelled) => Err(Error::new(
                ErrorCode::Cancelled,
                "coordinator TLS reload cancelled",
            )),
            Err(ReloadOutcomeErr::Failed(err)) => {
                let fallback = self
                    .active
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .as_ref()
                    .map(|(_, bundle)| Arc::clone(bundle));
                if let Some(last_working) = fallback {
                    warn_discovery_throttled(DiscoveryWarnEvent::CoordTlsReloadFailed, err.msg());
                    Ok(last_working)
                } else {
                    Err(err)
                }
            }
        }
    }

    fn load_or_reuse_outside_lock(
        &self,
    ) -> std::result::Result<Arc<ActiveCoordinatorTls>, ReloadError> {
        let (roots_file, cert_file, key_file, read_seq) = {
            let _read_guard = self
                .read_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let roots_file = match self.paths.roots.as_deref() {
                Some(path) => Some(read_bounded_regular_file(
                    path,
                    MAX_ROOTS_FILE_BYTES,
                    "discovery_tls_roots",
                    false,
                    true,
                )?),
                None => None,
            };

            let cert_file = match self.paths.cert.as_deref() {
                Some(path) => Some(read_bounded_regular_file(
                    path,
                    MAX_CERT_OR_KEY_FILE_BYTES,
                    "discovery_tls_cert",
                    false,
                    true,
                )?),
                None => None,
            };

            let key_file = match self.paths.key.as_deref() {
                Some(path) => Some(read_bounded_regular_file(
                    path,
                    MAX_CERT_OR_KEY_FILE_BYTES,
                    "discovery_tls_key",
                    true,
                    true,
                )?),
                None => None,
            };

            let read_seq = self.read_seq.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
            (roots_file, cert_file, key_file, read_seq)
        };

        let new_digest = TlsBundleDigest {
            roots_sha256: roots_file.as_deref().map(|b| sha256(b)),
            cert_sha256: cert_file.as_deref().map(|b| sha256(b)),
            key_sha256: key_file.as_deref().map(|b| sha256(b)),
        };

        // Brief lock strictly to check if digests match the active bundle.
        {
            let mut guard = self
                .active
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some((installed_seq, existing)) = guard.as_mut()
                && existing.digest == new_digest
            {
                *installed_seq = (*installed_seq).max(read_seq);
                return Ok(Arc::clone(existing));
            }
        }

        #[cfg(test)]
        if let Some(hook) = self
            .after_fast_path_miss
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
        {
            hook(read_seq);
        }

        // Parse and build outside lock; Zeroizing file buffers scrub on every exit path.
        let root_store = match roots_file.as_deref() {
            Some(bytes) => load_pem_root_store(bytes, "discovery_tls_roots", true)?,
            None => build_fallback_root_store(self.fallback_ca, true)?,
        };

        let builder = crate::tls_crypto::client_config_builder_tls13()
            .map_err(ReloadError::Fatal)?
            .with_root_certificates(root_store);

        let (client_config, identity) = match (cert_file.as_deref(), key_file.as_deref()) {
            (Some(cert_bytes), Some(key_bytes)) => {
                let mut certs = Vec::new();
                for item in CertificateDer::pem_slice_iter(cert_bytes) {
                    let cert = item.map_err(|_| {
                        ReloadError::Retryable(tls_err(
                            "failed to parse PEM certificate in discovery_tls_cert",
                            true,
                        ))
                    })?;
                    certs.push(cert);
                }
                if certs.is_empty() {
                    return Err(ReloadError::Retryable(tls_err(
                        "discovery_tls_cert contains no PEM certificates",
                        true,
                    )));
                }

                // Parse SANs strictly from certs[0] while passing the full PEM chain to rustls.
                let resolved_identity =
                    select_x_questdb_identity(certs[0].as_ref(), self.paths.identity.as_deref())
                        .map_err(ReloadError::Retryable)?;

                let mut key_guard = parse_single_private_key_pem_zeroizing(key_bytes)?;
                let key = key_guard.take().ok_or_else(|| {
                    ReloadError::Fatal(tls_err(
                        "discovery_tls_key contains no PEM private key",
                        true,
                    ))
                })?;

                // rustls validates private key parsing and cert/key pairing in CertifiedKey::from_der.
                let cfg = builder.with_client_auth_cert(certs, key).map_err(|_| {
                    ReloadError::Retryable(tls_err(
                        "discovery_tls_cert and discovery_tls_key are invalid or do not match",
                        true,
                    ))
                })?;
                (cfg, Some(resolved_identity))
            }
            (None, None) => (builder.with_no_client_auth(), None),
            _ => {
                return Err(ReloadError::Fatal(tls_err(
                    "discovery_tls_cert and discovery_tls_key must be configured together",
                    true,
                )));
            }
        };

        // Never export :9093 session keys to SSLKEYLOGFILE even when `tls-key-log` is enabled.
        let bundle = Arc::new(ActiveCoordinatorTls {
            client_config: Arc::new(client_config),
            identity,
            digest: new_digest,
        });

        let mut guard = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((installed_seq, existing)) = guard.as_ref()
            && *installed_seq > read_seq
        {
            return Ok(Arc::clone(existing));
        }
        *guard = Some((read_seq, Arc::clone(&bundle)));
        Ok(bundle)
    }
}

// ---------------------------------------------------------------------------
// QuestDB data-plane CA roots reloader (Seam 3)
// ---------------------------------------------------------------------------

/// Active immutable QuestDB data-plane TLS configuration and 32-byte roots digest.
pub(crate) struct ActiveRoots {
    pub client_config: Arc<ClientConfig>,
    pub digest: [u8; 32],
}

impl Debug for ActiveRoots {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveRoots")
            .field("digest", &self.digest)
            .finish()
    }
}

/// Outside-lock CA roots reloader for QuestDB data-plane connections (PEM, JKS, PKCS#12).
///
/// Unconditionally disables TLS client authentication and has no code path to skip certificate
/// verification.
pub(crate) struct TlsRootsReloader {
    roots_path: Option<PathBuf>,
    password: Option<Zeroizing<String>>,
    fallback_ca: CertificateAuthority,
    /// Serializes `(file read, read_seq allocation)` so concurrent rotations cannot assign a
    /// higher `read_seq` to an older file snapshot. Never held across hashing, parsing, retry
    /// sleeps, or `self.active`.
    read_lock: Mutex<()>,
    read_seq: AtomicU64,
    active: Mutex<Option<(u64, Arc<ActiveRoots>)>>,
    #[cfg(test)]
    after_fast_path_miss: Mutex<Option<ReloadMissHook>>,
    #[cfg(test)]
    retry_delay: Mutex<Option<Duration>>,
    #[cfg(test)]
    before_retry_sleep: Mutex<Option<BeforeRetryHook>>,
}

impl Debug for TlsRootsReloader {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsRootsReloader")
            .field(
                "roots_path",
                &self.roots_path.as_ref().map(|_| "<redacted>"),
            )
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("fallback_ca", &self.fallback_ca)
            .finish()
    }
}

impl TlsRootsReloader {
    /// Validates and performs the initial bounded regular-file load (`<= 8 MiB`, PEM/JKS/PKCS#12).
    ///
    /// Fails closed on startup with data-plane `TlsError` (`is_coordinator_tls_error() == false`,
    /// raw file paths redacted). Unconditionally disables TLS client auth and insecure skip.
    #[allow(dead_code)]
    pub(crate) fn new(
        roots_path: Option<PathBuf>,
        password: Option<Zeroizing<String>>,
        fallback_ca: CertificateAuthority,
    ) -> Result<Self> {
        Self::new_inner(
            roots_path,
            password,
            fallback_ca,
            #[cfg(test)]
            None,
        )
    }

    fn new_inner(
        roots_path: Option<PathBuf>,
        password: Option<Zeroizing<String>>,
        fallback_ca: CertificateAuthority,
        #[cfg(test)] before_retry_sleep: Option<BeforeRetryHook>,
    ) -> Result<Self> {
        if roots_path.is_none() && password.is_some() {
            return Err(tls_err(
                "tls_roots_password requires an explicit tls_roots file path",
                false,
            ));
        }
        let reloader = Self {
            roots_path,
            password,
            fallback_ca,
            read_lock: Mutex::new(()),
            read_seq: AtomicU64::new(0),
            active: Mutex::new(None),
            #[cfg(test)]
            after_fast_path_miss: Mutex::new(None),
            #[cfg(test)]
            retry_delay: Mutex::new(None),
            #[cfg(test)]
            before_retry_sleep: Mutex::new(before_retry_sleep),
        };
        let startup_deadline = Instant::now() + STARTUP_RELOAD_BUDGET;
        let abort = LookupAbortHandle::new();
        reloader.client_config(startup_deadline, &abort)?;
        Ok(reloader)
    }

    /// Reconnect check returning the active data-plane `Arc<ClientConfig>`.
    ///
    /// Executes bounded regular-file reads, SHA-256 hashing, parsing, and 1 retry after an
    /// abortable `min(50 ms, remaining_budget)` sleep strictly outside `self.active`. On reload
    /// error after startup, retains the last working CA and logs `5 s`-throttled
    /// `data_plane_roots_reload_failed`.
    #[allow(dead_code)]
    pub(crate) fn client_config(
        &self,
        deadline: Instant,
        abort: &LookupAbortHandle,
    ) -> Result<Arc<ClientConfig>> {
        if abort.is_aborted() {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "data-plane TLS roots reload cancelled",
            ));
        }

        if self.roots_path.is_none() {
            let cached = self
                .active
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_ref()
                .map(|(_, active)| Arc::clone(active));
            if let Some(active) = cached {
                return Ok(Arc::clone(&active.client_config));
            }
        }

        #[cfg(not(test))]
        let attempt_res =
            run_with_one_abortable_retry(deadline, abort, || self.load_or_reuse_outside_lock());
        #[cfg(test)]
        let attempt_res = {
            let delay = *self
                .retry_delay
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let before_retry = self
                .before_retry_sleep
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            if delay.is_none() && before_retry.is_none() {
                run_with_one_abortable_retry(deadline, abort, || self.load_or_reuse_outside_lock())
            } else {
                run_with_one_abortable_retry_inner(
                    deadline,
                    abort,
                    delay.unwrap_or(RELOAD_RETRY_DELAY),
                    before_retry.as_deref(),
                    || self.load_or_reuse_outside_lock(),
                )
            }
        };
        match attempt_res {
            Ok(active) => Ok(Arc::clone(&active.client_config)),
            Err(ReloadOutcomeErr::Cancelled) => Err(Error::new(
                ErrorCode::Cancelled,
                "data-plane TLS roots reload cancelled",
            )),
            Err(ReloadOutcomeErr::Failed(err)) => {
                let fallback = self
                    .active
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .as_ref()
                    .map(|(_, active)| Arc::clone(active));
                if let Some(last_working) = fallback {
                    warn_discovery_throttled(
                        DiscoveryWarnEvent::DataPlaneRootsReloadFailed,
                        err.msg(),
                    );
                    Ok(Arc::clone(&last_working.client_config))
                } else {
                    Err(err)
                }
            }
        }
    }

    fn load_or_reuse_outside_lock(&self) -> std::result::Result<Arc<ActiveRoots>, ReloadError> {
        let (roots_file, read_seq) = {
            let _read_guard = self
                .read_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let roots_file = match self.roots_path.as_deref() {
                Some(path) => Some(read_bounded_regular_file(
                    path,
                    MAX_ROOTS_FILE_BYTES,
                    "tls_roots",
                    false,
                    false,
                )?),
                None => None,
            };

            let read_seq = self.read_seq.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
            (roots_file, read_seq)
        };

        let new_digest = roots_file.as_deref().map_or([0u8; 32], |b| sha256(b));

        // Brief lock strictly to compare the 32-byte digest and reuse the active config.
        {
            let mut guard = self
                .active
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some((installed_seq, existing)) = guard.as_mut()
                && existing.digest == new_digest
            {
                *installed_seq = (*installed_seq).max(read_seq);
                return Ok(Arc::clone(existing));
            }
        }

        #[cfg(test)]
        if let Some(hook) = self
            .after_fast_path_miss
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
        {
            hook(read_seq);
        }

        // Parse and build outside lock; Zeroizing file buffer scrubs on every exit path.
        let root_store = match (roots_file.as_deref(), self.password.as_deref()) {
            (Some(bytes), Some(pwd)) => load_truststore_root_store(bytes, pwd)?,
            (Some(bytes), None) => load_pem_root_store(bytes, "tls_roots", false)?,
            (None, None) => build_fallback_root_store(self.fallback_ca, false)?,
            (None, Some(_)) => {
                return Err(ReloadError::Fatal(tls_err(
                    "tls_roots_password requires an explicit tls_roots file path",
                    false,
                )));
            }
        };

        // Unconditionally disable TLS client auth and never install an insecure verifier.
        let client_config = crate::tls_crypto::client_config_builder()
            .map_err(ReloadError::Fatal)?
            .with_root_certificates(root_store)
            .with_no_client_auth();

        let active = Arc::new(ActiveRoots {
            client_config: Arc::new(client_config),
            digest: new_digest,
        });

        let mut guard = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((installed_seq, existing)) = guard.as_ref()
            && *installed_seq > read_seq
        {
            return Ok(Arc::clone(existing));
        }
        *guard = Some((read_seq, Arc::clone(&active)));
        Ok(active)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64ct::{Base64, Encoding};
    use std::fs;
    use std::thread;

    fn fixture_path(name: &str) -> PathBuf {
        let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        p.pop();
        p.push("tls_certs");
        p.push(name);
        p
    }

    fn fixture_bytes(name: &str) -> Vec<u8> {
        fs::read(fixture_path(name)).unwrap()
    }

    /// Produces a valid DER expired CA certificate by replacing the UTCTime validity timestamps in
    /// `server_rootCA.pem` with past dates (2010..2015), preserving exact ASN.1 TLV lengths.
    fn expired_ca_pem() -> Vec<u8> {
        let orig = fixture_bytes("server_rootCA.pem");
        let ca_der = CertificateDer::pem_slice_iter(&orig)
            .next()
            .unwrap()
            .unwrap();
        let mut der = ca_der.as_ref().to_vec();

        // Locate the two consecutive 13-byte UTCTime values (tag 0x17, len 0x0d, ending in 'Z').
        let mut found = 0usize;
        let mut i = 0;
        while i + 15 <= der.len() && found < 2 {
            if der[i] == 0x17 && der[i + 1] == 0x0D && der[i + 14] == b'Z' {
                let replacement = if found == 0 {
                    b"100101000000Z"
                } else {
                    b"150101000000Z"
                };
                der[i + 2..i + 15].copy_from_slice(replacement);
                found += 1;
                i += 15;
            } else {
                i += 1;
            }
        }
        assert_eq!(found, 2, "fixture CA must contain two UTCTime timestamps");

        let b64 = Base64::encode_string(&der);
        format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n").into_bytes()
    }

    fn write_restricted_key(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    #[test]
    fn windows_device_path_prefix_detection() {
        for blocked in [
            r"\\.\pipe\coord",
            r"\\.\NUL",
            r"//./pipe/coord",
            r"\\?\pipe\test",
            r"\\?\PIPE\Test",
            r"//?/pipe/test",
            r"\\?\GLOBALROOT\Device\Null",
            r"\\?\globalroot\x",
            r"//?/globalroot/x",
        ] {
            assert!(
                is_windows_device_path(blocked),
                "must reject device path: {blocked}"
            );
        }
        for allowed in [
            r"C:\certs\ca.pem",
            r"\\?\C:\certs\ca.pem",
            "/etc/questdb/ca.pem",
            "relative/ca.pem",
        ] {
            assert!(
                !is_windows_device_path(allowed),
                "must allow normal path: {allowed}"
            );
        }
    }

    #[test]
    fn coordinator_one_way_mtls_full_chain_dual_ca_and_digest_reuse() {
        let dir = tempfile::tempdir().unwrap();
        let roots_path = dir.path().join("roots.pem");
        let cert_path = dir.path().join("client.crt");
        let key_path = dir.path().join("client.key");

        // Dual-CA bundle: [expired_CA, valid_CA] must parse both anchors and reload cleanly.
        let mut dual_ca = expired_ca_pem();
        dual_ca.extend_from_slice(&fixture_bytes("server_rootCA.pem"));
        assert_eq!(
            load_pem_root_store(&dual_ca, "discovery_tls_roots", true)
                .unwrap()
                .len(),
            2,
            "dual-CA bundle must retain both expired and valid trust anchors"
        );
        fs::write(&roots_path, &dual_ca).unwrap();

        // Full PEM chain: [leaf_with_san, ca_cert].
        let mut full_chain = fixture_bytes("server.crt");
        full_chain.extend_from_slice(&fixture_bytes("server_rootCA.pem"));
        fs::write(&cert_path, &full_chain).unwrap();
        write_restricted_key(&key_path, &fixture_bytes("server.key"));

        // One-way TLS
        let one_way = CoordinatorTlsReloader::new(
            DiscoveryTlsPaths {
                roots: Some(roots_path.clone()),
                cert: None,
                key: None,
                identity: None,
            },
            CertificateAuthority::PemFile,
        )
        .unwrap();
        let abort = LookupAbortHandle::new();
        let b1 = one_way
            .refresh(Instant::now() + Duration::from_secs(1), &abort)
            .unwrap();
        let b2 = one_way
            .refresh(Instant::now() + Duration::from_secs(1), &abort)
            .unwrap();
        assert!(b1.identity.is_none());
        assert!(!b1.client_config.client_auth_cert_resolver.has_certs());
        assert!(
            Arc::ptr_eq(&b1, &b2),
            "unchanged digest must reuse the active bundle without rebuilding"
        );

        // mTLS auto-extracted identity + exact leaf DNS spelling with explicit case-insensitive ID.
        let mtls = CoordinatorTlsReloader::new(
            DiscoveryTlsPaths {
                roots: Some(roots_path.clone()),
                cert: Some(cert_path.clone()),
                key: Some(key_path.clone()),
                identity: Some("LOCALHOST".to_string()),
            },
            CertificateAuthority::PemFile,
        )
        .unwrap();
        let m1 = mtls
            .refresh(Instant::now() + Duration::from_secs(1), &abort)
            .unwrap();
        assert_eq!(m1.identity.as_deref(), Some("localhost"));
        assert!(m1.client_config.client_auth_cert_resolver.has_certs());
        assert!(
            !m1.client_config
                .key_log
                .will_log("CLIENT_HANDSHAKE_TRAFFIC_SECRET")
        );

        // Debug formatting redacts paths and identity.
        let dbg = format!("{mtls:?}");
        assert!(!dbg.contains("LOCALHOST"), "{dbg}");
        assert!(!dbg.contains("client.key"), "{dbg}");
    }

    #[test]
    fn coordinator_rejects_mismatched_key_leaf_without_san_multi_key_and_oversized() {
        let dir = tempfile::tempdir().unwrap();
        let secret_dir = dir.path().join("secret-tenant-path");
        fs::create_dir_all(&secret_dir).unwrap();

        let roots_path = secret_dir.join("ca.pem");
        fs::write(&roots_path, fixture_bytes("server_rootCA.pem")).unwrap();

        // 1. Mismatched cert/key pair: server.crt + server_rootCA.key
        let cert_path = secret_dir.join("server.crt");
        let wrong_key = secret_dir.join("wrong.key");
        fs::write(&cert_path, fixture_bytes("server.crt")).unwrap();
        write_restricted_key(&wrong_key, &fixture_bytes("server_rootCA.key"));

        let err = CoordinatorTlsReloader::new(
            DiscoveryTlsPaths {
                roots: Some(roots_path.clone()),
                cert: Some(cert_path.clone()),
                key: Some(wrong_key),
                identity: None,
            },
            CertificateAuthority::PemFile,
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::TlsError);
        assert!(err.is_coordinator_tls_error());
        assert!(!err.msg().contains("secret-tenant-path"), "{}", err.msg());

        // 2. [leaf_no_san, intermediate_with_san] paired with leaf's matching key:
        //    server_rootCA.pem has no SAN while server.crt has DNS:localhost.
        let no_san_chain = secret_dir.join("no_san_leaf.pem");
        let mut chain_bytes = fixture_bytes("server_rootCA.pem");
        chain_bytes.extend_from_slice(&fixture_bytes("server.crt"));
        fs::write(&no_san_chain, &chain_bytes).unwrap();
        let ca_key = secret_dir.join("ca.key");
        write_restricted_key(&ca_key, &fixture_bytes("server_rootCA.key"));

        let err = CoordinatorTlsReloader::new(
            DiscoveryTlsPaths {
                roots: Some(roots_path.clone()),
                cert: Some(no_san_chain),
                key: Some(ca_key),
                identity: None,
            },
            CertificateAuthority::PemFile,
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::TlsError);
        assert!(err.is_coordinator_tls_error());

        // 3. Multi-key PEM is classified Fatal (never retried) with coordinator TlsError.
        let multi_key = secret_dir.join("multi.key");
        let mut two_keys = fixture_bytes("server.key");
        two_keys.extend_from_slice(&fixture_bytes("server.key"));
        write_restricted_key(&multi_key, &two_keys);

        let multi_key_reloader = CoordinatorTlsReloader {
            paths: DiscoveryTlsPaths {
                roots: Some(roots_path.clone()),
                cert: Some(cert_path.clone()),
                key: Some(multi_key.clone()),
                identity: None,
            },
            fallback_ca: CertificateAuthority::PemFile,
            read_lock: Mutex::new(()),
            read_seq: AtomicU64::new(0),
            active: Mutex::new(None),
            after_fast_path_miss: Mutex::new(None),
            retry_delay: Mutex::new(None),
            before_retry_sleep: Mutex::new(None),
        };
        match multi_key_reloader.load_or_reuse_outside_lock() {
            Err(ReloadError::Fatal(err)) => {
                assert_eq!(err.code(), ErrorCode::TlsError);
                assert!(err.is_coordinator_tls_error());
                assert!(
                    err.msg().contains("exactly one private key"),
                    "{}",
                    err.msg()
                );
            }
            other => panic!("expected Fatal error for multi-key PEM, got {other:?}"),
        }
        let err = CoordinatorTlsReloader::new(
            DiscoveryTlsPaths {
                roots: Some(roots_path.clone()),
                cert: Some(cert_path.clone()),
                key: Some(multi_key),
                identity: None,
            },
            CertificateAuthority::PemFile,
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::TlsError);
        assert!(err.is_coordinator_tls_error());

        // 4. Oversized cert (> 1 MiB) and roots (> 8 MiB) are classified Fatal (never retried).
        let big_cert = secret_dir.join("big.crt");
        fs::write(&big_cert, vec![b'A'; MAX_CERT_OR_KEY_FILE_BYTES + 1]).unwrap();
        let ok_key = secret_dir.join("ok.key");
        write_restricted_key(&ok_key, &fixture_bytes("server.key"));
        assert!(matches!(
            read_bounded_regular_file(
                &big_cert,
                MAX_CERT_OR_KEY_FILE_BYTES,
                "discovery_tls_cert",
                false,
                true,
            ),
            Err(ReloadError::Fatal(_))
        ));
        let err = CoordinatorTlsReloader::new(
            DiscoveryTlsPaths {
                roots: Some(roots_path),
                cert: Some(big_cert),
                key: Some(ok_key),
                identity: None,
            },
            CertificateAuthority::PemFile,
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::TlsError);
        assert!(err.is_coordinator_tls_error());

        let big_roots = secret_dir.join("big_roots.pem");
        fs::write(&big_roots, vec![b'B'; MAX_ROOTS_FILE_BYTES + 1]).unwrap();
        assert!(matches!(
            read_bounded_regular_file(&big_roots, MAX_ROOTS_FILE_BYTES, "tls_roots", false, false),
            Err(ReloadError::Fatal(_))
        ));
        let err = TlsRootsReloader::new(Some(big_roots), None, CertificateAuthority::PemFile)
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::TlsError);
        assert!(!err.is_coordinator_tls_error());
        assert!(!err.msg().contains("secret-tenant-path"), "{}", err.msg());
    }

    #[test]
    fn corrupt_reload_retains_last_working_bundle_and_recovers_on_next_valid_write() {
        let dir = tempfile::tempdir().unwrap();
        let roots_path = dir.path().join("roots.pem");
        fs::write(&roots_path, fixture_bytes("server_rootCA.pem")).unwrap();

        let coord = CoordinatorTlsReloader::new(
            DiscoveryTlsPaths {
                roots: Some(roots_path.clone()),
                cert: None,
                key: None,
                identity: None,
            },
            CertificateAuthority::PemFile,
        )
        .unwrap();
        let data_plane = TlsRootsReloader::new(
            Some(roots_path.clone()),
            None,
            CertificateAuthority::PemFile,
        )
        .unwrap();

        let abort = LookupAbortHandle::new();
        let coord_v1 = coord
            .refresh(Instant::now() + Duration::from_secs(1), &abort)
            .unwrap();
        let dp_v1 = data_plane
            .client_config(Instant::now() + Duration::from_secs(1), &abort)
            .unwrap();
        assert!(!dp_v1.client_auth_cert_resolver.has_certs());

        // Overwrite with corrupt bytes -> both reloaders retain the exact v1 bundle.
        fs::write(&roots_path, b"not-a-valid-pem").unwrap();
        let coord_fallback = coord
            .refresh(Instant::now() + Duration::from_millis(1), &abort)
            .unwrap();
        let dp_fallback = data_plane
            .client_config(Instant::now() + Duration::from_millis(1), &abort)
            .unwrap();
        assert!(Arc::ptr_eq(&coord_v1, &coord_fallback));
        assert!(Arc::ptr_eq(&dp_v1, &dp_fallback));

        // Rotate to a new valid bundle (dual-CA) -> both pick up the new digest and swap configs.
        let mut rotated = expired_ca_pem();
        rotated.extend_from_slice(&fixture_bytes("server_rootCA.pem"));
        fs::write(&roots_path, &rotated).unwrap();

        let coord_v2 = coord
            .refresh(Instant::now() + Duration::from_secs(1), &abort)
            .unwrap();
        let dp_v2 = data_plane
            .client_config(Instant::now() + Duration::from_secs(1), &abort)
            .unwrap();
        assert!(!Arc::ptr_eq(&coord_v1, &coord_v2));
        assert!(!Arc::ptr_eq(&dp_v1, &dp_v2));
        assert_ne!(coord_v1.digest, coord_v2.digest);
    }

    #[test]
    fn transient_empty_file_recovers_within_50ms_retry_outside_lock_and_abort_cancels_promptly() {
        use std::sync::atomic::AtomicBool;

        let dir = tempfile::tempdir().unwrap();
        let roots_path = dir.path().join("roots.pem");
        fs::write(&roots_path, fixture_bytes("server_rootCA.pem")).unwrap();

        let reloader = Arc::new(
            TlsRootsReloader::new(
                Some(roots_path.clone()),
                None,
                CertificateAuthority::PemFile,
            )
            .unwrap(),
        );
        let v1 = reloader
            .client_config(
                Instant::now() + Duration::from_secs(1),
                &LookupAbortHandle::new(),
            )
            .unwrap();

        // Simulate in-place truncation before reload; deterministically finish rotation via the
        // pre-retry hook after attempt 0 observes the empty file and verify `active` lock is NOT held.
        fs::write(&roots_path, b"").unwrap();
        let hook_ran = Arc::new(AtomicBool::new(false));
        let hook_ran_cb = Arc::clone(&hook_ran);
        let reloader_ref = Arc::clone(&reloader);
        let writer_path = roots_path.clone();
        let mut rotated = expired_ca_pem();
        rotated.extend_from_slice(&fixture_bytes("server_rootCA.pem"));
        *reloader.retry_delay.lock().unwrap() = Some(Duration::from_millis(5));
        *reloader.before_retry_sleep.lock().unwrap() = Some(Arc::new(move || {
            assert!(
                reloader_ref.active.try_lock().is_ok(),
                "active bundle mutex must not be held during retry sleep"
            );
            fs::write(&writer_path, &rotated).unwrap();
            hook_ran_cb.store(true, Ordering::SeqCst);
        }));

        let v2 = reloader
            .client_config(
                Instant::now() + Duration::from_secs(5),
                &LookupAbortHandle::new(),
            )
            .unwrap();
        assert!(
            hook_ran.load(Ordering::SeqCst),
            "retry hook must have fired"
        );
        assert!(
            !Arc::ptr_eq(&v1, &v2),
            "retry after transient empty file must observe completed rotation"
        );

        // Zero remaining budget skips the retry sleep and falls back to last working bundle.
        *reloader.before_retry_sleep.lock().unwrap() = None;
        fs::write(&roots_path, b"").unwrap();
        let v_fallback = reloader
            .client_config(Instant::now(), &LookupAbortHandle::new())
            .unwrap();
        assert!(Arc::ptr_eq(&v2, &v_fallback));

        // Abort fires during the retry window (extended to 5 s in test to avoid OS sleep race) ->
        // returns Cancelled promptly.
        *reloader.retry_delay.lock().unwrap() = Some(Duration::from_secs(5));
        let abort = LookupAbortHandle::new();
        let abort_trigger = abort.clone();
        let canceller = thread::spawn(move || {
            abort_trigger.wait_until_sleeping(Duration::from_secs(5));
            abort_trigger.abort();
        });
        let t0 = Instant::now();
        let err = reloader
            .client_config(Instant::now() + Duration::from_secs(10), &abort)
            .unwrap_err();
        canceller.join().unwrap();
        assert_eq!(err.code(), ErrorCode::Cancelled);
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "abort during retry sleep must cancel promptly, took {:?}",
            t0.elapsed()
        );
    }

    #[test]
    fn data_plane_reloader_fallback_ca_and_password_guards() {
        // PemFile without roots_path fails closed with data-plane TlsError.
        let err = TlsRootsReloader::new(None, None, CertificateAuthority::PemFile).unwrap_err();
        assert_eq!(err.code(), ErrorCode::TlsError);
        assert!(!err.is_coordinator_tls_error());

        // Password without roots_path fails closed with data-plane TlsError.
        let err = TlsRootsReloader::new(
            None,
            Some(Zeroizing::new("secret".to_string())),
            crate::discovery::types::default_fallback_ca(),
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::TlsError);
        assert!(!err.is_coordinator_tls_error());

        // Fallback CA (webpki or native roots depending on feature cut) caches and reuses config.
        let fallback = crate::discovery::types::default_fallback_ca();
        if fallback != CertificateAuthority::PemFile {
            let reloader = TlsRootsReloader::new(None, None, fallback).unwrap();
            let abort = LookupAbortHandle::new();
            let c1 = reloader
                .client_config(Instant::now() + Duration::from_secs(1), &abort)
                .unwrap();
            let c2 = reloader
                .client_config(Instant::now() + Duration::from_secs(1), &abort)
                .unwrap();
            assert!(Arc::ptr_eq(&c1, &c2));
            assert!(!c1.client_auth_cert_resolver.has_certs());
        }
    }

    #[test]
    fn data_plane_reloader_supports_jks_pkcs12_and_rejects_empty_pem() {
        let dir = tempfile::tempdir().unwrap();
        let empty_pem = dir.path().join("empty.pem");
        fs::write(&empty_pem, b"").unwrap();
        let err = TlsRootsReloader::new(Some(empty_pem), None, CertificateAuthority::PemFile)
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::TlsError);
        assert!(!err.is_coordinator_tls_error());

        // Build JKS and PKCS#12 truststores from server_rootCA.pem.
        let ca_pem = fixture_bytes("server_rootCA.pem");
        let ca_der = CertificateDer::pem_slice_iter(&ca_pem)
            .next()
            .unwrap()
            .unwrap();
        let ca_der_bytes = ca_der.as_ref().to_vec();

        let mut jks_ks = jks::KeyStore::new();
        jks_ks
            .set_trusted_certificate_entry(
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
        let ks_path = dir.path().join("trust.store");
        {
            let mut f = fs::File::create(&ks_path).unwrap();
            jks_ks.store(&mut f, b"changeit").unwrap();
        }

        let reloader = TlsRootsReloader::new(
            Some(ks_path.clone()),
            Some(Zeroizing::new("changeit".to_string())),
            CertificateAuthority::PemFile,
        )
        .unwrap();
        let abort = LookupAbortHandle::new();
        let cfg_jks = reloader
            .client_config(Instant::now() + Duration::from_secs(1), &abort)
            .unwrap();
        assert!(!cfg_jks.client_auth_cert_resolver.has_certs());

        // Rotate in place from JKS to PKCS#12 with the same password.
        let mut p12_ks = p12_keystore::KeyStore::new();
        let p12_cert = p12_keystore::Certificate::from_der(&ca_der_bytes).unwrap();
        p12_ks.add_entry("ca", p12_keystore::KeyStoreEntry::Certificate(p12_cert));
        let p12_bytes = p12_ks.writer("changeit").write().unwrap();
        fs::write(&ks_path, &p12_bytes).unwrap();

        let cfg_p12 = reloader
            .client_config(Instant::now() + Duration::from_secs(1), &abort)
            .unwrap();
        assert!(!Arc::ptr_eq(&cfg_jks, &cfg_p12));
        assert!(!cfg_p12.client_auth_cert_resolver.has_certs());

        // Debug redacts path and password.
        let dbg = format!("{reloader:?}");
        assert!(!dbg.contains("changeit"), "{dbg}");
        assert!(!dbg.contains("trust.store"), "{dbg}");
    }

    #[cfg(unix)]
    #[test]
    fn unix_symlink_rotation_fifo_rejection_and_key_permissions() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();

        // 1. Kubernetes-style ..data symlink swap rotation.
        let v1_dir = dir.path().join("v1");
        let v2_dir = dir.path().join("v2");
        fs::create_dir_all(&v1_dir).unwrap();
        fs::create_dir_all(&v2_dir).unwrap();
        fs::write(v1_dir.join("ca.pem"), fixture_bytes("server_rootCA.pem")).unwrap();
        let mut dual_ca = expired_ca_pem();
        dual_ca.extend_from_slice(&fixture_bytes("server_rootCA.pem"));
        fs::write(v2_dir.join("ca.pem"), &dual_ca).unwrap();

        let data_link = dir.path().join("..data");
        symlink(&v1_dir, &data_link).unwrap();
        let ca_link = dir.path().join("ca.pem");
        symlink(data_link.join("ca.pem"), &ca_link).unwrap();

        let reloader =
            TlsRootsReloader::new(Some(ca_link.clone()), None, CertificateAuthority::PemFile)
                .unwrap();
        let abort = LookupAbortHandle::new();
        let c1 = reloader
            .client_config(Instant::now() + Duration::from_secs(1), &abort)
            .unwrap();

        // Atomic symlink flip: create temp symlink and rename over ..data.
        let tmp_link = dir.path().join("..data_tmp");
        symlink(&v2_dir, &tmp_link).unwrap();
        fs::rename(&tmp_link, &data_link).unwrap();

        let c2 = reloader
            .client_config(Instant::now() + Duration::from_secs(1), &abort)
            .unwrap();
        assert!(!Arc::ptr_eq(&c1, &c2), "symlink swap must trigger reload");

        // 2. FIFO and symlink-to-FIFO reject in < 100 ms without hanging.
        let fifo_path = dir.path().join("test.fifo");
        let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        // SAFETY: valid NUL-terminated path with standard FIFO mode bits.
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed");
        let fifo_link = dir.path().join("link_to_fifo");
        symlink(&fifo_path, &fifo_link).unwrap();

        for non_regular in [&fifo_path, &fifo_link, &v1_dir] {
            let t0 = Instant::now();
            assert!(matches!(
                read_bounded_regular_file(
                    non_regular,
                    MAX_ROOTS_FILE_BYTES,
                    "tls_roots",
                    false,
                    false,
                ),
                Err(ReloadError::Fatal(_))
            ));
            let err = TlsRootsReloader::new(
                Some(non_regular.clone()),
                None,
                CertificateAuthority::PemFile,
            )
            .unwrap_err();
            assert_eq!(err.code(), ErrorCode::TlsError);
            assert!(
                t0.elapsed() < Duration::from_secs(2),
                "non-regular file open must not block indefinitely: {:?}",
                t0.elapsed()
            );
        }

        // 3. Key permissions: 0644 succeeds (with throttled warning), 0666 is Fatal (no retry).
        let roots_path = v1_dir.join("ca.pem");
        let cert_path = dir.path().join("client.crt");
        let key_path = dir.path().join("client.key");
        fs::write(&cert_path, fixture_bytes("server.crt")).unwrap();
        fs::write(&key_path, fixture_bytes("server.key")).unwrap();

        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            CoordinatorTlsReloader::new(
                DiscoveryTlsPaths {
                    roots: Some(roots_path.clone()),
                    cert: Some(cert_path.clone()),
                    key: Some(key_path.clone()),
                    identity: None,
                },
                CertificateAuthority::PemFile,
            )
            .is_ok()
        );

        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(matches!(
            read_bounded_regular_file(
                &key_path,
                MAX_CERT_OR_KEY_FILE_BYTES,
                "discovery_tls_key",
                true,
                true,
            ),
            Err(ReloadError::Fatal(_))
        ));
        let err = CoordinatorTlsReloader::new(
            DiscoveryTlsPaths {
                roots: Some(roots_path),
                cert: Some(cert_path),
                key: Some(key_path),
                identity: None,
            },
            CertificateAuthority::PemFile,
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::TlsError);
        assert!(err.is_coordinator_tls_error());
    }

    #[test]
    fn retry_helper_deterministic_fatal_retryable_and_deadline_clamping() {
        let base = Instant::now();
        assert_eq!(compute_retry_deadline(base, base), None);
        assert_eq!(
            compute_retry_deadline(base + Duration::from_millis(1), base),
            None
        );
        assert_eq!(
            compute_retry_deadline(base, base + Duration::from_millis(15)),
            Some(base + Duration::from_millis(15))
        );
        assert_eq!(
            compute_retry_deadline(base, base + Duration::from_secs(5)),
            Some(base + RELOAD_RETRY_DELAY)
        );

        // Fatal error invokes attempt_fn strictly once without sleeping.
        let abort = LookupAbortHandle::new();
        let mut attempts = 0usize;
        let res: std::result::Result<(), ReloadOutcomeErr> =
            run_with_one_abortable_retry(Instant::now() + Duration::from_secs(5), &abort, || {
                attempts += 1;
                Err(ReloadError::Fatal(tls_err("fatal failure", true)))
            });
        assert_eq!(attempts, 1);
        assert!(matches!(res, Err(ReloadOutcomeErr::Failed(_))));

        // Retryable error with already-expired deadline invokes attempt_fn strictly once.
        let mut attempts = 0usize;
        let past = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap_or_else(Instant::now);
        let res: std::result::Result<(), ReloadOutcomeErr> =
            run_with_one_abortable_retry(past, &abort, || {
                attempts += 1;
                Err(ReloadError::Retryable(tls_err("transient failure", true)))
            });
        assert_eq!(attempts, 1);
        assert!(matches!(res, Err(ReloadOutcomeErr::Failed(_))));

        // Retryable error with generous remaining budget retries once through the production
        // entrypoint and returns on attempt 2 without racing wall-clock stalls.
        let mut attempts = 0usize;
        let res: std::result::Result<u32, ReloadOutcomeErr> =
            run_with_one_abortable_retry(Instant::now() + Duration::from_secs(5), &abort, || {
                attempts += 1;
                if attempts == 1 {
                    Err(ReloadError::Retryable(tls_err("transient failure", true)))
                } else {
                    Ok(42)
                }
            });
        assert_eq!(attempts, 2);
        assert!(matches!(res, Ok(42)));
    }

    #[test]
    fn trailing_truncated_pem_after_valid_key_retries_and_recovers() {
        use std::sync::atomic::AtomicBool;

        let dir = tempfile::tempdir().unwrap();
        let roots_path = dir.path().join("roots.pem");
        let cert_path = dir.path().join("client.crt");
        let key_path = dir.path().join("client.key");
        fs::write(&roots_path, fixture_bytes("server_rootCA.pem")).unwrap();
        fs::write(&cert_path, fixture_bytes("server.crt")).unwrap();
        let valid_key = fixture_bytes("server.key");

        let mut truncated_trailing = valid_key.clone();
        truncated_trailing.extend_from_slice(b"\n-----BEGIN CERTIFICATE-----\nAAAA");
        write_restricted_key(&key_path, &truncated_trailing);

        let reloader = Arc::new(CoordinatorTlsReloader {
            paths: DiscoveryTlsPaths {
                roots: Some(roots_path),
                cert: Some(cert_path),
                key: Some(key_path.clone()),
                identity: None,
            },
            fallback_ca: CertificateAuthority::PemFile,
            read_lock: Mutex::new(()),
            read_seq: AtomicU64::new(0),
            active: Mutex::new(None),
            after_fast_path_miss: Mutex::new(None),
            retry_delay: Mutex::new(Some(Duration::from_millis(5))),
            before_retry_sleep: Mutex::new(None),
        });

        // Must be classified Retryable with a parse error, NOT Fatal multi-key.
        match reloader.load_or_reuse_outside_lock() {
            Err(ReloadError::Retryable(err)) => {
                assert_eq!(err.code(), ErrorCode::TlsError);
                assert!(err.is_coordinator_tls_error());
                assert!(
                    err.msg().contains("failed to parse PEM private key"),
                    "{}",
                    err.msg()
                );
                assert!(
                    !err.msg().contains("exactly one private key"),
                    "{}",
                    err.msg()
                );
            }
            other => panic!("expected Retryable parse error, got {other:?}"),
        }

        // Fixing the file via the pre-retry hook lets refresh() recover deterministically on retry.
        let hook_ran = Arc::new(AtomicBool::new(false));
        let hook_ran_cb = Arc::clone(&hook_ran);
        let writer_path = key_path.clone();
        *reloader.before_retry_sleep.lock().unwrap() = Some(Arc::new(move || {
            write_restricted_key(&writer_path, &valid_key);
            hook_ran_cb.store(true, Ordering::SeqCst);
        }));
        let abort = LookupAbortHandle::new();
        let bundle = reloader
            .refresh(Instant::now() + Duration::from_secs(5), &abort)
            .unwrap();
        assert!(
            hook_ran.load(Ordering::SeqCst),
            "retry hook must have fired"
        );
        assert_eq!(bundle.identity.as_deref(), Some("localhost"));
    }

    #[test]
    fn transient_not_found_recovers_within_50ms_retry_and_coordinator_fallback_ca_reuses_bundle() {
        use std::sync::atomic::AtomicBool;

        let dir = tempfile::tempdir().unwrap();
        let roots_path = dir.path().join("roots.pem");
        fs::write(&roots_path, fixture_bytes("server_rootCA.pem")).unwrap();

        let reloader = Arc::new(
            TlsRootsReloader::new(
                Some(roots_path.clone()),
                None,
                CertificateAuthority::PemFile,
            )
            .unwrap(),
        );
        let v1 = reloader
            .client_config(
                Instant::now() + Duration::from_secs(1),
                &LookupAbortHandle::new(),
            )
            .unwrap();

        // Unlink the file; missing path must classify as Retryable and recover after recreate.
        fs::remove_file(&roots_path).unwrap();
        assert!(matches!(
            read_bounded_regular_file(&roots_path, MAX_ROOTS_FILE_BYTES, "tls_roots", false, false),
            Err(ReloadError::Retryable(_))
        ));

        let abort = LookupAbortHandle::new();
        let hook_ran = Arc::new(AtomicBool::new(false));
        let hook_ran_cb = Arc::clone(&hook_ran);
        let writer_path = roots_path.clone();
        let mut rotated = expired_ca_pem();
        rotated.extend_from_slice(&fixture_bytes("server_rootCA.pem"));
        *reloader.retry_delay.lock().unwrap() = Some(Duration::from_millis(5));
        *reloader.before_retry_sleep.lock().unwrap() = Some(Arc::new(move || {
            fs::write(&writer_path, &rotated).unwrap();
            hook_ran_cb.store(true, Ordering::SeqCst);
        }));

        let v2 = reloader
            .client_config(Instant::now() + Duration::from_secs(5), &abort)
            .unwrap();
        assert!(
            hook_ran.load(Ordering::SeqCst),
            "retry hook must have fired"
        );
        assert!(
            !Arc::ptr_eq(&v1, &v2),
            "recreating an unlinked file before the retry attempt must load the new roots"
        );

        // CoordinatorTlsReloader no-file fallback-CA fast path + PemFile rejection.
        let err = CoordinatorTlsReloader::new(
            DiscoveryTlsPaths {
                roots: None,
                cert: None,
                key: None,
                identity: None,
            },
            CertificateAuthority::PemFile,
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::TlsError);
        assert!(err.is_coordinator_tls_error());

        let fallback = crate::discovery::types::default_fallback_ca();
        if fallback != CertificateAuthority::PemFile {
            let coord = CoordinatorTlsReloader::new(
                DiscoveryTlsPaths {
                    roots: None,
                    cert: None,
                    key: None,
                    identity: None,
                },
                fallback,
            )
            .unwrap();
            let b1 = coord
                .refresh(Instant::now() + Duration::from_secs(1), &abort)
                .unwrap();
            let b2 = coord
                .refresh(Instant::now() + Duration::from_secs(1), &abort)
                .unwrap();
            assert!(Arc::ptr_eq(&b1, &b2));
            assert!(b1.identity.is_none());
            assert_eq!(
                b1.digest,
                TlsBundleDigest {
                    roots_sha256: None,
                    cert_sha256: None,
                    key_sha256: None,
                }
            );
        }
    }

    #[test]
    fn append_zeroizing_and_large_regular_file_read_preserve_bytes_and_digest() {
        let mut buf = Zeroizing::new(Vec::with_capacity(8));
        let mut expected = Vec::new();
        for i in 0u8..40 {
            let chunk = [i; 11];
            append_zeroizing(&mut buf, &chunk, 1024);
            expected.extend_from_slice(&chunk);
            assert!(buf.capacity() <= 1024);
        }
        assert_eq!(buf.as_slice(), expected.as_slice());

        // File larger than the 64 KiB initial buffer cap exercises zeroizing growth in
        // read_bounded_regular_file.
        let dir = tempfile::tempdir().unwrap();
        let large_pem = dir.path().join("large_roots.pem");
        let mut payload = vec![b'#'; 70 * 1024];
        payload.push(b'\n');
        payload.extend_from_slice(&fixture_bytes("server_rootCA.pem"));
        fs::write(&large_pem, &payload).unwrap();

        let read_bytes =
            read_bounded_regular_file(&large_pem, MAX_ROOTS_FILE_BYTES, "tls_roots", false, false)
                .expect("70 KiB file must load cleanly");
        assert_eq!(read_bytes.as_slice(), payload.as_slice());
        assert_eq!(sha256(&read_bytes), crate::tls_crypto::sha256(&payload));
    }

    fn build_test_server_config(
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> Arc<rustls::ServerConfig> {
        let cert_pem = fixture_bytes("server.crt");
        let key_pem = fixture_bytes("server.key");
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
            .map(|item| item.unwrap())
            .collect();
        let key = PrivateKeyDer::from_pem_slice(&key_pem).unwrap();
        let cfg = rustls::ServerConfig::builder_with_provider(crate::tls_crypto::provider())
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        Arc::new(cfg)
    }

    fn run_in_memory_handshake(
        client_cfg: Arc<ClientConfig>,
        server_cfg: Arc<rustls::ServerConfig>,
        server_name: &'static str,
    ) -> std::result::Result<rustls::ProtocolVersion, rustls::Error> {
        let name = rustls_pki_types::ServerName::try_from(server_name).unwrap();
        let mut client = rustls::ClientConnection::new(client_cfg, name)?;
        let mut server = rustls::ServerConnection::new(server_cfg)?;
        let mut buf = Vec::new();

        for _ in 0..16 {
            let mut progress = false;
            while client.wants_write() {
                buf.clear();
                client.write_tls(&mut buf).unwrap();
                if !buf.is_empty() {
                    progress = true;
                    let mut rd = &buf[..];
                    server.read_tls(&mut rd).unwrap();
                    server.process_new_packets()?;
                }
            }
            while server.wants_write() {
                buf.clear();
                server.write_tls(&mut buf).unwrap();
                if !buf.is_empty() {
                    progress = true;
                    let mut rd = &buf[..];
                    client.read_tls(&mut rd).unwrap();
                    client.process_new_packets()?;
                }
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(client
                    .protocol_version()
                    .expect("completed handshake must report negotiated TLS version"));
            }
            if !progress {
                break;
            }
        }
        panic!("in-memory TLS handshake did not converge");
    }

    #[test]
    fn coordinator_and_data_plane_handshakes_enforce_tls13_and_trust_roots() {
        let dir = tempfile::tempdir().unwrap();
        let roots_path = dir.path().join("roots.pem");
        let mut dual_ca = expired_ca_pem();
        dual_ca.extend_from_slice(&fixture_bytes("server_rootCA.pem"));
        fs::write(&roots_path, &dual_ca).unwrap();

        let coord = CoordinatorTlsReloader::new(
            DiscoveryTlsPaths {
                roots: Some(roots_path.clone()),
                cert: None,
                key: None,
                identity: None,
            },
            CertificateAuthority::PemFile,
        )
        .unwrap();
        let abort = LookupAbortHandle::new();
        let coord_cfg = coord
            .refresh(Instant::now() + Duration::from_secs(1), &abort)
            .unwrap()
            .client_config
            .clone();

        // CoordinatorTlsReloader succeeds on TLS 1.3 and rejects a TLS 1.2-only server.
        let tls13_server = build_test_server_config(&[&rustls::version::TLS13]);
        let tls12_server = build_test_server_config(&[&rustls::version::TLS12]);
        assert_eq!(
            run_in_memory_handshake(
                Arc::clone(&coord_cfg),
                Arc::clone(&tls13_server),
                "localhost"
            )
            .expect("TLS 1.3 handshake must succeed"),
            rustls::ProtocolVersion::TLSv1_3
        );
        assert!(
            run_in_memory_handshake(coord_cfg, Arc::clone(&tls12_server), "localhost").is_err(),
            "CoordinatorTlsReloader must reject TLS 1.2-only servers"
        );

        // TlsRootsReloader accepts certs signed by the configured root and rejects untrusted certs.
        let data_plane =
            TlsRootsReloader::new(Some(roots_path), None, CertificateAuthority::PemFile).unwrap();
        let trusted_cfg = data_plane
            .client_config(Instant::now() + Duration::from_secs(1), &abort)
            .unwrap();
        assert_eq!(
            run_in_memory_handshake(trusted_cfg, Arc::clone(&tls13_server), "localhost")
                .expect("trusted data-plane handshake must succeed"),
            rustls::ProtocolVersion::TLSv1_3
        );

        // Use the leaf cert (not the issuing CA) as the sole trust root so server.crt's issuer
        // is untrusted.
        let wrong_root_path = dir.path().join("wrong_root.pem");
        fs::write(&wrong_root_path, fixture_bytes("server.crt")).unwrap();
        let untrusted_reloader =
            TlsRootsReloader::new(Some(wrong_root_path), None, CertificateAuthority::PemFile)
                .unwrap();
        let untrusted_cfg = untrusted_reloader
            .client_config(Instant::now() + Duration::from_secs(1), &abort)
            .unwrap();
        assert!(
            matches!(
                run_in_memory_handshake(untrusted_cfg, tls13_server, "localhost"),
                Err(rustls::Error::InvalidCertificate(_))
            ),
            "TlsRootsReloader must reject certificates not signed by its configured root"
        );
    }

    #[test]
    fn stale_concurrent_read_seq_does_not_overwrite_newer_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let roots_path = dir.path().join("roots.pem");
        fs::write(&roots_path, fixture_bytes("server_rootCA.pem")).unwrap();

        let reloader = TlsRootsReloader::new(
            Some(roots_path.clone()),
            None,
            CertificateAuthority::PemFile,
        )
        .unwrap();
        let abort = LookupAbortHandle::new();
        let v1 = reloader
            .client_config(Instant::now() + Duration::from_secs(1), &abort)
            .unwrap();

        // Simulate a newer generation (seq=10) already installed while an older read_seq runs.
        {
            let mut guard = reloader.active.lock().unwrap();
            let (_, active) = guard.take().unwrap();
            *guard = Some((10, active));
        }
        let mut rotated = expired_ca_pem();
        rotated.extend_from_slice(&fixture_bytes("server_rootCA.pem"));
        fs::write(&roots_path, &rotated).unwrap();

        // read_seq advances to 2 (< 10), so the stale reload must NOT overwrite the active seq=10.
        let kept = reloader
            .client_config(Instant::now() + Duration::from_secs(1), &abort)
            .unwrap();
        assert!(Arc::ptr_eq(&v1, &kept));

        // Once read_seq surpasses 10, the rotated file installs normally.
        reloader.read_seq.store(10, Ordering::Release);
        let updated = reloader
            .client_config(Instant::now() + Duration::from_secs(1), &abort)
            .unwrap();
        assert!(!Arc::ptr_eq(&v1, &updated));
    }

    #[test]
    fn concurrent_v1_v2_v1_rollback_advances_installed_seq_on_digest_fast_path() {
        use std::sync::Condvar;

        struct TestLatch {
            state: Mutex<bool>,
            cv: Condvar,
        }

        impl TestLatch {
            fn new() -> Arc<Self> {
                Arc::new(Self {
                    state: Mutex::new(false),
                    cv: Condvar::new(),
                })
            }

            fn signal(&self) {
                let mut done = self
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                *done = true;
                self.cv.notify_all();
            }

            fn wait_timeout(&self, timeout: Duration, label: &str) {
                let deadline = Instant::now() + timeout;
                let mut done = self
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                while !*done {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    assert!(!rem.is_zero(), "timed out waiting for {label}");
                    let (guard, _) = self
                        .cv
                        .wait_timeout(done, rem)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    done = guard;
                }
            }
        }

        struct LatchReleaseGuard(Arc<TestLatch>);

        impl Drop for LatchReleaseGuard {
            fn drop(&mut self) {
                self.0.signal();
            }
        }

        fn verify_v1_v2_v1_rollback<T: Send + Sync + 'static>(
            label: &str,
            file: (&Path, &[u8], &[u8]),
            current_read_seq: impl Fn() -> u64,
            installed_seq: impl Fn() -> u64,
            install_hook: impl Fn(ReloadMissHook),
            reload: impl Fn() -> Arc<T> + Send + Sync + 'static,
        ) {
            let (roots_path, v1_bytes, v2_bytes) = file;
            let reload = Arc::new(reload);
            let v1 = reload();

            // Write v2 and synchronize Thread A right after its digest-miss check.
            fs::write(roots_path, v2_bytes).unwrap();
            let expected_v2_seq = current_read_seq() + 1;
            let expected_v1_rollback_seq = expected_v2_seq + 1;
            let entered_parse = TestLatch::new();
            let allow_install = TestLatch::new();
            let _release_on_unwind = LatchReleaseGuard(Arc::clone(&allow_install));
            {
                let entered = Arc::clone(&entered_parse);
                let allow = Arc::clone(&allow_install);
                install_hook(Arc::new(move |seq| {
                    if seq == expected_v2_seq {
                        entered.signal();
                        allow.wait_timeout(Duration::from_secs(5), "allow_install");
                    }
                }));
            }

            let reload_a = Arc::clone(&reload);
            let thread_a = thread::spawn(move || reload_a());

            // Wait until Thread A has read v2 and entered outside-lock parsing.
            entered_parse.wait_timeout(Duration::from_secs(5), "entered_parse");

            // Roll disk back to v1 and hit the digest fast path.
            fs::write(roots_path, v1_bytes).unwrap();
            let rolled_back = reload();
            assert!(Arc::ptr_eq(&v1, &rolled_back), "{label}: expected v1 reuse");
            assert_eq!(installed_seq(), expected_v1_rollback_seq);

            // Release Thread A to attempt installing stale v2 (expected_v2_seq < expected_v1_rollback_seq).
            allow_install.signal();
            let from_a = thread_a.join().unwrap();
            assert!(
                Arc::ptr_eq(&v1, &from_a),
                "{label}: stale v2 reload must not overwrite rolled-back v1 bundle"
            );
            assert_eq!(installed_seq(), expected_v1_rollback_seq);
            let after = reload();
            assert!(Arc::ptr_eq(&v1, &after), "{label}: expected v1 preserved");
        }

        let dir = tempfile::tempdir().unwrap();
        let v1_bytes = fixture_bytes("server_rootCA.pem");
        let mut v2_bytes = expired_ca_pem();
        v2_bytes.extend_from_slice(&v1_bytes);

        // 1. TlsRootsReloader: concurrent v1 -> v2 -> v1 rollback.
        {
            let roots_path = dir.path().join("roots_rollback.pem");
            fs::write(&roots_path, &v1_bytes).unwrap();
            let reloader = Arc::new(
                TlsRootsReloader::new(
                    Some(roots_path.clone()),
                    None,
                    CertificateAuthority::PemFile,
                )
                .unwrap(),
            );
            let r_seq = Arc::clone(&reloader);
            let r_inst = Arc::clone(&reloader);
            let r_hook = Arc::clone(&reloader);
            let r_load = Arc::clone(&reloader);
            verify_v1_v2_v1_rollback(
                "TlsRootsReloader",
                (&roots_path, &v1_bytes, &v2_bytes),
                move || r_seq.read_seq.load(Ordering::Acquire),
                move || r_inst.active.lock().unwrap().as_ref().unwrap().0,
                move |hook| *r_hook.after_fast_path_miss.lock().unwrap() = Some(hook),
                move || {
                    let abort = LookupAbortHandle::new();
                    r_load
                        .client_config(Instant::now() + Duration::from_secs(5), &abort)
                        .unwrap()
                },
            );
        }

        // 2. CoordinatorTlsReloader: concurrent v1 -> v2 -> v1 rollback.
        {
            let roots_path = dir.path().join("coord_roots_rollback.pem");
            fs::write(&roots_path, &v1_bytes).unwrap();
            let reloader = Arc::new(
                CoordinatorTlsReloader::new(
                    DiscoveryTlsPaths {
                        roots: Some(roots_path.clone()),
                        cert: None,
                        key: None,
                        identity: None,
                    },
                    CertificateAuthority::PemFile,
                )
                .unwrap(),
            );
            let r_seq = Arc::clone(&reloader);
            let r_inst = Arc::clone(&reloader);
            let r_hook = Arc::clone(&reloader);
            let r_load = Arc::clone(&reloader);
            verify_v1_v2_v1_rollback(
                "CoordinatorTlsReloader",
                (&roots_path, &v1_bytes, &v2_bytes),
                move || r_seq.read_seq.load(Ordering::Acquire),
                move || r_inst.active.lock().unwrap().as_ref().unwrap().0,
                move |hook| *r_hook.after_fast_path_miss.lock().unwrap() = Some(hook),
                move || {
                    let abort = LookupAbortHandle::new();
                    r_load
                        .refresh(Instant::now() + Duration::from_secs(5), &abort)
                        .unwrap()
                },
            );
        }
    }

    #[cfg(feature = "tls-native-certs")]
    #[test]
    fn native_cert_error_formatting_redacts_io_path() {
        let err = rustls_native_certs::Error {
            context: "failed to read PEM from file",
            kind: rustls_native_certs::ErrorKind::Io {
                inner: std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "permission denied",
                ),
                path: PathBuf::from("/etc/secret-tenant/custom-ca.pem"),
            },
        };
        let formatted = format_native_cert_error(&err);
        assert!(
            formatted.contains("failed to read PEM from file"),
            "{formatted}"
        );
        assert!(formatted.contains("permission denied"), "{formatted}");
        assert!(!formatted.contains("secret-tenant"), "{formatted}");
        assert!(!formatted.contains("custom-ca.pem"), "{formatted}");
    }

    #[test]
    fn retry_helper_does_not_start_second_attempt_when_sleep_reaches_deadline() {
        let abort = LookupAbortHandle::new();
        let mut attempts = 0usize;
        // Budget shorter than retry_delay: retry_until clamps to deadline, so once
        // the sleep completes the deadline has elapsed and attempt 2 must not run.
        let res: std::result::Result<(), ReloadOutcomeErr> = run_with_one_abortable_retry_inner(
            Instant::now() + Duration::from_millis(5),
            &abort,
            Duration::from_millis(50),
            None,
            || {
                attempts += 1;
                Err(ReloadError::Retryable(tls_err("transient failure", true)))
            },
        );
        assert_eq!(
            attempts, 1,
            "second attempt must not start after caller deadline elapsed during retry sleep"
        );
        assert!(matches!(res, Err(ReloadOutcomeErr::Failed(_))));
    }

    #[test]
    fn zeroizing_private_key_pem_parser_handles_valid_and_malformed_inputs() {
        let valid_pem = fixture_bytes("server.key");
        let mut parsed = parse_single_private_key_pem_zeroizing(&valid_pem)
            .expect("valid server.key must parse");
        assert!(parsed.take().is_some());

        // Non-key PEM block + valid key succeeds.
        let mut cert_and_key = fixture_bytes("server.crt");
        cert_and_key.extend_from_slice(&valid_pem);
        let mut parsed2 = parse_single_private_key_pem_zeroizing(&cert_and_key)
            .expect("certificate block followed by key must succeed");
        assert!(parsed2.take().is_some());

        // Empty / no key -> Retryable.
        assert!(matches!(
            parse_single_private_key_pem_zeroizing(b""),
            Err(ReloadError::Retryable(_))
        ));
        assert!(matches!(
            parse_single_private_key_pem_zeroizing(&fixture_bytes("server.crt")),
            Err(ReloadError::Retryable(_))
        ));

        // Invalid Base64 -> Retryable.
        let bad_b64 = b"-----BEGIN PRIVATE KEY-----\n@@@not-base64@@@\n-----END PRIVATE KEY-----\n";
        assert!(matches!(
            parse_single_private_key_pem_zeroizing(bad_b64),
            Err(ReloadError::Retryable(_))
        ));

        // Two keys -> Fatal.
        let mut two_keys = valid_pem.clone();
        two_keys.extend_from_slice(&valid_pem);
        assert!(matches!(
            parse_single_private_key_pem_zeroizing(&two_keys),
            Err(ReloadError::Fatal(_))
        ));
    }

    #[test]
    fn constructors_recover_when_tls_file_repaired_during_startup_retry() {
        let dir = tempfile::tempdir().unwrap();
        let valid_ca = fixture_bytes("server_rootCA.pem");

        // 1. CoordinatorTlsReloader: empty file on attempt 1, repaired before retry sleep.
        let coord_ca = dir.path().join("coord_startup_ca.pem");
        fs::write(&coord_ca, b"").unwrap();
        let coord_ca_repair = coord_ca.clone();
        let valid_ca_coord = valid_ca.clone();
        let coord_reloader = CoordinatorTlsReloader::new_inner(
            DiscoveryTlsPaths {
                roots: Some(coord_ca),
                cert: None,
                key: None,
                identity: None,
            },
            CertificateAuthority::PemFile,
            Some(Arc::new(move || {
                fs::write(&coord_ca_repair, &valid_ca_coord).unwrap();
            })),
        )
        .expect("CoordinatorTlsReloader startup must recover on second attempt after retry sleep");
        assert!(coord_reloader.active.lock().unwrap().is_some());

        // 2. TlsRootsReloader: missing file on attempt 1, created before retry sleep.
        let dp_ca = dir.path().join("dp_startup_ca.pem");
        let dp_ca_repair = dp_ca.clone();
        let dp_reloader = TlsRootsReloader::new_inner(
            Some(dp_ca),
            None,
            CertificateAuthority::PemFile,
            Some(Arc::new(move || {
                fs::write(&dp_ca_repair, &valid_ca).unwrap();
            })),
        )
        .expect("TlsRootsReloader startup must recover on second attempt after retry sleep");
        assert!(dp_reloader.active.lock().unwrap().is_some());
    }
}
