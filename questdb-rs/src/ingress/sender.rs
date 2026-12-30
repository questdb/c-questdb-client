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

// `SyncProtocolHandler` is cfg-pruned: with only `sync-sender-qwp-ws`
// enabled, the enum has just the two `*Ws` variants and a number
// of `_ =>` fallbacks here become unreachable. Suppress only in that
// exact configuration so a regression in the multi-handler builds
// still surfaces.
#![cfg_attr(
    not(any(
        feature = "sync-sender-tcp",
        feature = "sync-sender-http",
        feature = "sync-sender-qwp-udp"
    )),
    allow(unreachable_patterns)
)]

use crate::error::{self, Result};
#[cfg(feature = "sync-sender-qwp-ws")]
use crate::ingress::AckLevel;
#[cfg(feature = "_sync-sender")]
use crate::ingress::SenderBuilder;
use crate::ingress::{Buffer, Protocol, ProtocolVersion};
use std::fmt::{Debug, Formatter};
#[cfg(feature = "sync-sender-qwp-ws")]
use std::sync::atomic::Ordering;
#[cfg(feature = "sync-sender-qwp-ws")]
use std::time::{Duration, Instant};

#[cfg(feature = "sync-sender-qwp-udp")]
mod qwp_udp;

#[cfg(feature = "sync-sender-qwp-udp")]
pub(crate) use qwp_udp::*;

#[cfg(feature = "_sender-qwp-ws")]
mod qwp_ws_auth_rejection;

#[cfg(feature = "_sender-qwp-ws")]
mod qwp_ws_codec;

#[cfg(feature = "_sender-qwp-ws")]
mod qwp_ws_driver;

#[cfg(feature = "sync-sender-qwp-ws")]
mod qwp_ws_batch;

#[cfg(feature = "sync-sender-qwp-ws")]
pub(crate) use qwp_ws_driver::{
    ReconnectPolicy, ReconnectReason, ack_wait_timeout_error, reconnect_backoff_step,
    reconnect_error_is_foreground_terminal,
};

#[cfg(feature = "_sender-qwp-ws")]
pub(crate) mod qwp_ws_managed_fencer;

#[cfg(feature = "_sender-qwp-ws")]
pub(crate) mod qwp_ws_managed_upgrade;

#[cfg(feature = "_sender-qwp-ws")]
mod qwp_ws_ownership;

#[cfg(feature = "_sender-qwp-ws")]
mod qwp_ws_orphan;
#[cfg(all(test, feature = "_sender-qwp-ws"))]
pub(crate) use qwp_ws_orphan::has_any_sfa_file;
#[cfg(feature = "_sender-qwp-ws")]
pub(crate) use qwp_ws_orphan::is_candidate_orphan;

#[cfg(feature = "_sender-qwp-ws")]
pub(crate) mod qwp_ws_publisher;

#[cfg(feature = "_sender-qwp-ws")]
mod qwp_ws_queue;

#[cfg(feature = "_sender-qwp-ws")]
mod qwp_ws_sfa_segment;
#[cfg(all(test, feature = "_sender-qwp-ws"))]
pub(crate) use qwp_ws_sfa_segment::fail_sync_after_for_test;

#[cfg(feature = "_sender-qwp-ws")]
pub(crate) mod qwp_ws_sfa_manifest;

#[cfg(feature = "_sender-qwp-ws")]
mod qwp_ws_sfa_queue;
#[cfg(all(test, feature = "_sender-qwp-ws"))]
pub(crate) use qwp_ws_sfa_queue::{HotSpareCreationHookGuard, before_hot_spare_creation_for_test};

#[cfg(feature = "_sender-qwp-ws")]
mod qwp_ws_sfa_slot;

#[cfg(feature = "_sender-qwp-ws")]
pub(crate) mod qwp_ws_sfa_publisher;

#[cfg(feature = "_sender-qwp-ws")]
pub(crate) mod qwp_ws_sfa_symbol_dict;

#[cfg(feature = "_sender-qwp-ws")]
mod qwp_ws_sfa_catchup;

#[cfg(all(test, feature = "_sender-qwp-ws"))]
pub(crate) use qwp_ws_sfa_catchup::{SentDictMirror, fail_next_catch_up_allocation_for_test};

#[cfg(feature = "_sender-qwp-ws")]
pub(crate) use qwp_ws_ownership::QwpWsRoleReject;
#[cfg(feature = "_sender-qwp-ws")]
pub use qwp_ws_ownership::*;

#[cfg(feature = "sync-sender-qwp-ws")]
pub(crate) mod qwp_ws;

#[cfg(feature = "sync-sender-qwp-ws")]
pub(crate) use qwp_ws::*;

#[cfg(feature = "sync-sender-tcp")]
mod tcp;

#[cfg(feature = "sync-sender-tcp")]
pub(crate) use tcp::*;

#[cfg(feature = "sync-sender-tcp")]
use std::io::Write;

#[cfg(feature = "sync-sender-tcp")]
use crate::ingress::map_io_to_socket_err;

#[cfg(feature = "sync-sender-http")]
mod http;

#[cfg(feature = "sync-sender-http")]
pub(crate) use http::*;

/// The binding per-frame cap of a store-and-forward QWP/WebSocket publication:
/// the configured `max_buf_size`, clamped to the server's advertised
/// `X-QWP-Max-Batch-Size` (0 = not advertised) and to the queue's segment
/// payload capacity, which rejects any larger frame. Also reports whether the
/// server advertised a cap, whether or not it is the binding one.
#[cfg(feature = "sync-sender-qwp-ws")]
pub(crate) fn effective_hard_frame_cap(
    max_buf_size: usize,
    server_max_batch_size: usize,
    sfa_frame_payload_cap: usize,
) -> (usize, bool) {
    let configured_cap = if server_max_batch_size == 0 {
        max_buf_size
    } else {
        max_buf_size.min(server_max_batch_size)
    };
    (
        configured_cap.min(sfa_frame_payload_cap),
        server_max_batch_size != 0,
    )
}

/// Name the limit that [`effective_hard_frame_cap`] returns, so a size error
/// points at the setting that actually binds.
#[cfg(feature = "sync-sender-qwp-ws")]
fn effective_hard_frame_cap_source(
    max_buf_size: usize,
    server_max_batch_size: usize,
    sfa_frame_payload_cap: usize,
) -> &'static str {
    let (cap, _) =
        effective_hard_frame_cap(max_buf_size, server_max_batch_size, sfa_frame_payload_cap);
    if server_max_batch_size != 0 && cap == server_max_batch_size {
        "the server's advertised X-QWP-Max-Batch-Size"
    } else if cap == max_buf_size {
        "max_buf_size"
    } else {
        "the sf_max_segment_bytes segment payload capacity"
    }
}

#[allow(clippy::enum_variant_names)]
pub(crate) enum SyncProtocolHandler {
    #[cfg(feature = "sync-sender-qwp-udp")]
    SyncQwpUdp(SyncQwpUdpHandlerState),

    #[cfg(feature = "sync-sender-qwp-ws")]
    SyncQwpWs(Box<SyncQwpWsHandlerState>),

    #[cfg(feature = "sync-sender-qwp-ws")]
    ManualQwpWs(Box<ManualQwpWsHandlerState>),

    #[cfg(feature = "sync-sender-tcp")]
    SyncTcp(SyncConnection),

    #[cfg(feature = "sync-sender-http")]
    SyncHttp(SyncHttpHandlerState),
}

/// Connects to a QuestDB instance and inserts data via the configured
/// ingestion protocol.
///
/// * To construct an instance, use [`Sender::from_conf`] or the [`SenderBuilder`].
/// * To prepare messages, use [`Buffer`] objects.
/// * To send messages, call the [`flush`](Sender::flush) method.
pub struct Sender {
    descr: String,
    handler: SyncProtocolHandler,
    connected: bool,
    init_buf_size: usize,
    max_buf_size: usize,
    protocol: Protocol,
    protocol_version: ProtocolVersion,
    max_name_len: usize,
    #[cfg(feature = "_sender-qwp-ws")]
    qwp_ws_error_handler: QwpWsErrorHandler,
    #[cfg(feature = "_sender-qwp-ws")]
    conn_events: Option<std::sync::Arc<crate::ingress::conn_events::ConnectionEventSource>>,
}

impl Debug for Sender {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::result::Result<(), std::fmt::Error> {
        f.write_str(self.descr.as_str())
    }
}

impl Sender {
    /// Total connection events discarded by the listener inbox's
    /// drop-oldest policy. `0` when no listener is registered.
    #[cfg(feature = "_sender-qwp-ws")]
    pub fn connection_events_dropped(&self) -> u64 {
        self.conn_events
            .as_deref()
            .map(|events| events.dropped())
            .unwrap_or(0)
    }

    /// Total connection events delivered to the listener. `0` when no
    /// listener is registered.
    #[cfg(feature = "_sender-qwp-ws")]
    pub fn connection_events_delivered(&self) -> u64 {
        self.conn_events
            .as_deref()
            .map(|events| events.delivered())
            .unwrap_or(0)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        descr: String,
        handler: SyncProtocolHandler,
        init_buf_size: usize,
        max_buf_size: usize,
        protocol: Protocol,
        protocol_version: ProtocolVersion,
        max_name_len: usize,
        #[cfg(feature = "_sender-qwp-ws")] qwp_ws_error_handler: QwpWsErrorHandler,
        #[cfg(feature = "_sender-qwp-ws")] conn_events: Option<
            std::sync::Arc<crate::ingress::conn_events::ConnectionEventSource>,
        >,
    ) -> Self {
        Self {
            descr,
            handler,
            connected: true,
            init_buf_size,
            max_buf_size,
            protocol,
            protocol_version,
            max_name_len,
            #[cfg(feature = "_sender-qwp-ws")]
            qwp_ws_error_handler,
            #[cfg(feature = "_sender-qwp-ws")]
            conn_events,
        }
    }

    /// Create a new `Sender` instance from the given configuration string.
    ///
    /// The format of the string is: `"http::addr=host:port;key=value;...;"`.
    ///
    /// Instead of `"http"`, you can also specify `"https"`, `"tcp"`, `"tcps"`,
    /// and `"udp"`.
    ///
    /// We recommend HTTP for most cases because it provides more features, like
    /// reporting errors to the client and supporting transaction control. TCP can
    /// sometimes be faster in higher-latency networks, but misses a number of
    /// features.
    ///
    /// Keys in the config string correspond to same-named methods on `SenderBuilder`.
    ///
    /// For the full list of keys and values, see the docs on [`SenderBuilder`].
    ///
    /// You can also load the configuration from an environment variable.
    /// See [`Sender::from_env`].
    ///
    /// In the case of TCP, this synchronously establishes the TCP connection, and
    /// returns once the connection is fully established. If the connection
    /// requires authentication or TLS, these will also be completed before
    /// returning.
    #[cfg(feature = "_sync-sender")]
    pub fn from_conf<T: AsRef<str>>(conf: T) -> Result<Self> {
        SenderBuilder::from_conf(conf)?.build()
    }

    /// Create a new `Sender` from the configuration stored in the `QDB_CLIENT_CONF`
    /// environment variable. The format is the same as that accepted by
    /// [`Sender::from_conf`].
    ///
    /// In the case of TCP, this synchronously establishes the TCP connection, and
    /// returns once the connection is fully established. If the connection
    /// requires authentication or TLS, these will also be completed before
    /// returning.
    #[cfg(feature = "_sync-sender")]
    pub fn from_env() -> Result<Self> {
        SenderBuilder::from_env()?.build()
    }

    /// Creates a new [`Buffer`] using the sender's protocol settings
    pub fn new_buffer(&self) -> Buffer {
        #[cfg(feature = "sync-sender-qwp-udp")]
        if matches!(&self.handler, SyncProtocolHandler::SyncQwpUdp(_)) {
            return Buffer::qwp_with_max_name_len(self.max_name_len);
        }

        #[cfg(feature = "sync-sender-qwp-ws")]
        if matches!(
            &self.handler,
            SyncProtocolHandler::SyncQwpWs(_) | SyncProtocolHandler::ManualQwpWs(_)
        ) {
            return Buffer::qwp_ws_with_max_name_len(self.max_name_len);
        }

        Buffer::with_init_capacity_and_max_name_len(
            self.protocol_version,
            self.init_buf_size,
            self.max_name_len,
        )
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    fn drain_qwp_ws_error_notifications(&mut self) -> Result<()> {
        loop {
            let error = match &mut self.handler {
                SyncProtocolHandler::SyncQwpWs(state) => {
                    qwp_ws_poll_sender_error_notification_background(state)?
                }
                SyncProtocolHandler::ManualQwpWs(state) => {
                    qwp_ws_poll_sender_error_notification_manual(state)?
                }
                _ => return Ok(()),
            };
            let Some(error) = error else {
                return Ok(());
            };
            self.qwp_ws_error_handler.handle(&error);
        }
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    fn flush_qwp_ws_buffer(&mut self, buf: &Buffer, transactional: bool) -> Result<Option<u64>> {
        if !matches!(
            &self.handler,
            SyncProtocolHandler::SyncQwpWs(_) | SyncProtocolHandler::ManualQwpWs(_)
        ) {
            return Err(error::fmt!(
                InvalidApiCall,
                "QWP/WebSocket FSN methods are only supported for QWP/WebSocket senders."
            ));
        }
        match &self.handler {
            SyncProtocolHandler::SyncQwpWs(state) => {
                if let Err(err) = qwp_ws_check_error_background(state) {
                    let _ = self.drain_qwp_ws_error_notifications();
                    return Err(err);
                }
            }
            SyncProtocolHandler::ManualQwpWs(state) => {
                if let Err(err) = qwp_ws_check_error_manual(state) {
                    let _ = self.drain_qwp_ws_error_notifications();
                    return Err(err);
                }
            }
            _ => unreachable!("QWP/WebSocket handler was checked above"),
        }
        self.drain_qwp_ws_error_notifications()?;

        let qwp = buf.as_qwp_ws().ok_or_else(|| {
            error::fmt!(
                InvalidApiCall,
                "QWP/WebSocket sender requires a QWP/WebSocket buffer created by `Sender::new_buffer()`."
            )
        })?;
        qwp.check_can_flush()?;
        if qwp.is_empty() {
            return Ok(None);
        }
        if transactional {
            return Err(error::fmt!(
                InvalidApiCall,
                "Transactional flushes are not supported for QWP/WebSocket."
            ));
        }

        let (server_max, sfa_frame_payload_cap) = self
            .qwp_ws_frame_cap_inputs()
            .expect("QWP/WebSocket handler was checked above");
        let (max, server_max_known) =
            effective_hard_frame_cap(self.max_buf_size, server_max, sfa_frame_payload_cap);
        let not_in_frames_hint = qwp_ws_not_in_frames_hint(
            max >= self.max_buf_size,
            server_max_known,
            match &self.handler {
                SyncProtocolHandler::SyncQwpWs(state) => state.encoder_delta_dict_enabled(),
                SyncProtocolHandler::ManualQwpWs(state) => state.encoder_delta_dict_enabled(),
                _ => unreachable!("QWP/WebSocket handler was checked above"),
            },
        );
        let flushed = match &mut self.handler {
            SyncProtocolHandler::SyncQwpWs(state) => {
                flush_qwp_ws(state, qwp, max, self.max_buf_size, server_max_known)
            }
            SyncProtocolHandler::ManualQwpWs(state) => {
                flush_qwp_ws_manual(state, qwp, max, self.max_buf_size, server_max_known)
            }
            _ => unreachable!("QWP/WebSocket handler was checked above"),
        };
        let result = match flushed {
            Ok(fsn) => Ok(fsn),
            // The error is complete: its limit is not the frame cap.
            Err(QwpWsFlushError::Refused(err)) => return Err(err),
            Err(QwpWsFlushError::Failed(err)) => Err(err),
        };
        // After a flush that stopped part way the sender takes no more
        // flushes, as after a failure of the connection.
        if result.as_ref().is_err_and(|err| {
            matches!(
                err.code(),
                crate::ErrorCode::SocketError | crate::ErrorCode::FlushAborted
            )
        }) {
            self.connected = false;
        }
        result.map_err(|err| {
            if err.code() == crate::ErrorCode::BatchTooLarge {
                let source = effective_hard_frame_cap_source(
                    self.max_buf_size,
                    server_max,
                    sfa_frame_payload_cap,
                );
                let msg = format!(
                    "{} The cap is set by {}.{}",
                    err.msg(),
                    source,
                    not_in_frames_hint
                );
                err.reclassified(crate::ErrorCode::BatchTooLarge, msg)
            } else {
                err
            }
        })
    }

    /// The server's advertised cap (0 = not advertised) and the queue's segment
    /// payload capacity, or `None` for a sender that is not QWP/WebSocket.
    #[cfg(feature = "sync-sender-qwp-ws")]
    fn qwp_ws_frame_cap_inputs(&self) -> Option<(usize, usize)> {
        match &self.handler {
            SyncProtocolHandler::SyncQwpWs(state) => Some((
                state.server_max_batch_size.load(Ordering::Acquire),
                state.sfa_frame_payload_cap,
            )),
            SyncProtocolHandler::ManualQwpWs(state) => Some((
                state.server_max_batch_size.load(Ordering::Acquire),
                state.sfa_frame_payload_cap,
            )),
            _ => None,
        }
    }

    #[allow(unused_variables)]
    fn flush_impl(&mut self, buf: &Buffer, transactional: bool) -> Result<()> {
        #[cfg(feature = "sync-sender-qwp-udp")]
        #[allow(irrefutable_let_patterns)]
        if let SyncProtocolHandler::SyncQwpUdp(ref mut state) = self.handler {
            let qwp = buf.as_qwp().ok_or_else(|| {
                error::fmt!(
                    InvalidApiCall,
                    "QWP/UDP sender requires a QWP buffer created by `Sender::new_buffer()`."
                )
            })?;
            qwp.check_can_flush()?;
            if qwp.is_empty() {
                return Ok(());
            }
            if qwp.len() > self.max_buf_size {
                return Err(error::fmt!(
                    InvalidApiCall,
                    "Could not flush buffer: QWP buffer size hint of {} exceeds maximum configured allowed size of {} bytes.",
                    qwp.len(),
                    self.max_buf_size
                ));
            }
            if transactional {
                return Err(error::fmt!(
                    InvalidApiCall,
                    "Transactional flushes are not supported for QWP/UDP."
                ));
            }
            return flush_qwp_udp(state, qwp);
        }

        #[cfg(feature = "sync-sender-qwp-ws")]
        if matches!(
            &self.handler,
            SyncProtocolHandler::SyncQwpWs(_) | SyncProtocolHandler::ManualQwpWs(_)
        ) {
            return self.flush_qwp_ws_buffer(buf, transactional).map(|_| ());
        }

        if !self.connected {
            return Err(error::fmt!(
                SocketError,
                "Could not flush buffer: not connected to database."
            ));
        }
        let ilp = buf.as_ilp().ok_or_else(|| {
            error::fmt!(
                InvalidApiCall,
                "ILP sender requires an ILP buffer. QWP buffers must be flushed with a QWP/UDP sender."
            )
        })?;
        ilp.check_can_flush()?;

        let bytes = ilp.as_bytes();
        if bytes.is_empty() {
            return Ok(());
        }

        if ilp.len() > self.max_buf_size {
            return Err(error::fmt!(
                InvalidApiCall,
                "Could not flush buffer: Buffer size of {} exceeds maximum configured allowed size of {} bytes.",
                ilp.len(),
                self.max_buf_size
            ));
        }

        self.check_protocol_version(ilp.protocol_version())?;
        match self.handler {
            #[cfg(feature = "sync-sender-tcp")]
            SyncProtocolHandler::SyncTcp(ref mut conn) => {
                if transactional {
                    return Err(error::fmt!(
                        InvalidApiCall,
                        "Transactional flushes are not supported for ILP over TCP."
                    ));
                }
                conn.write_all(bytes).map_err(|io_err| {
                    self.connected = false;
                    map_io_to_socket_err("Could not flush buffer: ", io_err)
                })?;
                conn.flush().map_err(|io_err| {
                    self.connected = false;
                    map_io_to_socket_err("Could not flush to network: ", io_err)
                })?;
                Ok(())
            }
            #[cfg(feature = "sync-sender-http")]
            SyncProtocolHandler::SyncHttp(ref state) => {
                if transactional && !ilp.transactional() {
                    return Err(error::fmt!(
                        InvalidApiCall,
                        "Buffer contains lines for multiple tables. \
                        Transactional flushes are only supported for buffers containing lines for a single table."
                    ));
                }
                let request_min_throughput = *state.config.request_min_throughput;
                let extra_time = if request_min_throughput > 0 {
                    (bytes.len() as f64) / (request_min_throughput as f64)
                } else {
                    0.0f64
                };

                // The auth header is resolved inside `http_send_with_retries`.
                // Its first retryable failure starts the same `retry_timeout`
                // deadline later used by request retries. A token provider is
                // called there, and a recoverable provider failure is
                // re-resolved rather than ending the flush:
                // resolving out here returned a `SocketError` after zero
                // requests, and the Python binding clears its sender-owned
                // buffer on any flush failure, so the batch died on a transient
                // the budget was meant to cover.
                match http_send_with_retries(
                    state,
                    bytes,
                    *state.config.request_timeout + std::time::Duration::from_secs_f64(extra_time),
                    *state.config.retry_timeout,
                    *state.config.retry_max_backoff,
                ) {
                    Ok(res) => {
                        if res.status().is_client_error() || res.status().is_server_error() {
                            Err(parse_http_error(res.status().as_u16(), res))
                        } else {
                            res.into_body();
                            Ok(())
                        }
                    }
                    Err(err) => Err(err),
                }
            }
            #[cfg(feature = "sync-sender-qwp-udp")]
            SyncProtocolHandler::SyncQwpUdp(_) => Err(error::fmt!(
                InvalidApiCall,
                "internal error: QWP/UDP handler in ILP flush path"
            )),
            #[cfg(feature = "sync-sender-qwp-ws")]
            SyncProtocolHandler::SyncQwpWs(_) => Err(error::fmt!(
                InvalidApiCall,
                "internal error: QWP/WebSocket handler in ILP flush path"
            )),
            #[cfg(feature = "sync-sender-qwp-ws")]
            SyncProtocolHandler::ManualQwpWs(_) => Err(error::fmt!(
                InvalidApiCall,
                "internal error: manual QWP/WebSocket handler in ILP flush path"
            )),
        }
    }

    /// Send the batch of rows in the buffer to the QuestDB server, and, if the
    /// `transactional` parameter is true, ensure the flush will be transactional.
    ///
    /// A flush is transactional iff all the rows belong to the same table. This allows
    /// QuestDB to treat the flush as a single database transaction, because it doesn't
    /// support transactions spanning multiple tables. Additionally, only ILP-over-HTTP
    /// supports transactional flushes; QWP/UDP is a best-effort datagram transport and
    /// has no flush-level atomicity guarantee.
    ///
    /// If the flush wouldn't be transactional, this function returns an error and
    /// doesn't flush any data.
    ///
    /// The function sends an HTTP request and waits for the response. If the server
    /// responds with an error, it returns a descriptive error. In the case of a network
    /// error, it retries until it has exhausted the retry time budget.
    ///
    /// All the data stays in the buffer. Clear the buffer before starting a new batch.
    #[cfg(feature = "sync-sender-http")]
    pub fn flush_and_keep_with_flags(&mut self, buf: &Buffer, transactional: bool) -> Result<()> {
        self.flush_impl(buf, transactional)
    }

    /// Send the given buffer of rows to the QuestDB server.
    ///
    /// All the data stays in the buffer. Clear the buffer before starting a new batch.
    ///
    /// To send and clear in one step, call [Sender::flush] instead.
    pub fn flush_and_keep(&mut self, buf: &Buffer) -> Result<()> {
        self.flush_impl(buf, false)
    }

    /// Send the given buffer of rows to the QuestDB server, clearing the buffer.
    ///
    /// After this function returns, the buffer is empty and ready for the next batch.
    /// If you want to preserve the buffer contents, call [Sender::flush_and_keep]. If
    /// you want to ensure the flush is transactional, call
    /// [Sender::flush_and_keep_with_flags].
    ///
    /// With ILP-over-HTTP, this function sends an HTTP request and waits for the
    /// response. If the server responds with an error, it returns a descriptive error.
    /// In the case of a network error, it retries until it has exhausted the retry time
    /// budget.
    ///
    /// With ILP-over-TCP, the function blocks only until the buffer is flushed to the
    /// underlying OS-level network socket, without waiting to actually send it to the
    /// server. In the case of an error, the server will quietly disconnect: consult the
    /// server logs for error messages.
    ///
    /// With QWP-over-UDP, the function sends one or more UDP datagrams and returns
    /// local socket errors only. A successful return does not guarantee delivery, and
    /// when a flush spans multiple datagrams there is no all-or-nothing guarantee for
    /// the logical batch.
    ///
    /// With QWP-over-WebSocket, the function publishes the rows into local
    /// memory or Store-and-Forward storage and returns without waiting for the
    /// submitted frame's server ACK. A buffer larger than one frame is
    /// published as several frames that the server commits together, where the
    /// sender supports it: see `Sender::effective_frame_cap`. It may still
    /// wait for local capacity. In the default background progress mode, a
    /// sender-owned runner sends, receives ACKs, reconnects, and replays as
    /// needed. In manual progress
    /// mode, the caller must use `Sender::drive_once` or
    /// `Sender::wait` to advance WebSocket progress. Server or
    /// transport failures observed later are reported by subsequent sender
    /// calls. If local capacity does not free up within
    /// `sf_append_deadline_millis` while the sender is disconnected and
    /// reconnecting keeps failing, the error names that failure and carries
    /// its OIDC detail (`Error::oidc_error`), as a `Sender::wait` timeout
    /// does. A flush in several frames that stops after some of them were
    /// published fails with
    /// [`ErrorCode::FlushAborted`](crate::ErrorCode::FlushAborted), which says
    /// what of it may be committed and what to do next. A sender that stops
    /// for a reason of its own while a flush still queues its frames, such as
    /// a transport failure or a server rejection of a frame, fails that flush
    /// with the code of that reason instead: that is the sender's usual
    /// terminal error, in doubt when a frame of the flush may have been sent.
    /// Either way the buffer keeps its rows.
    ///
    /// HTTP should be the first choice, but use TCP if you need to continuously send
    /// data to the server at a high rate.
    ///
    /// To improve the HTTP performance, send larger buffers (with more rows), and
    /// consider parallelizing writes using multiple senders from multiple threads.
    pub fn flush(&mut self, buf: &mut Buffer) -> crate::Result<()> {
        self.flush_impl(buf, false)?;
        buf.clear();
        Ok(())
    }

    /// Publish the QWP/WebSocket buffer and return the highest published frame
    /// sequence number.
    ///
    /// This is QWP/WebSocket-specific. It has the same local-publication
    /// semantics as [`Sender::flush`]: it returns after the frame is accepted
    /// by the local replay queue, before the server necessarily ACKs it. Empty
    /// buffers return `Ok(None)`.
    ///
    /// Use this when you need non-blocking/pipelined progress tracking on this
    /// sender stream: keep the returned FSN and compare it with
    /// [`Self::acked_fsn`], or with [`Self::completed_fsn`] to pick the
    /// completion level. Use [`Self::wait`] instead when you only need a
    /// blocking barrier for everything published so far.
    #[cfg(feature = "sync-sender-qwp-ws")]
    pub fn flush_and_get_fsn(&mut self, buf: &mut Buffer) -> Result<Option<u64>> {
        let fsn = self.flush_and_keep_and_get_fsn(buf)?;
        buf.clear();
        Ok(fsn)
    }

    /// Publish the QWP/WebSocket buffer without clearing it and return the
    /// highest published frame sequence number.
    ///
    /// The returned FSN has the same local-publication semantics as
    /// [`Self::flush_and_get_fsn`].
    #[cfg(feature = "sync-sender-qwp-ws")]
    pub fn flush_and_keep_and_get_fsn(&mut self, buf: &Buffer) -> Result<Option<u64>> {
        self.flush_qwp_ws_buffer(buf, false)
    }

    /// Return the binding per-frame cap of this QWP/WebSocket sender and whether
    /// the current connection advertised `X-QWP-Max-Batch-Size`, whether or not
    /// that value is the binding limit.
    ///
    /// The cap is the smallest of `max_buf_size`, the server's advertised cap
    /// and the store-and-forward segment payload capacity. On a connection
    /// that advertised `X-QWP-Max-Batch-Size` the sender sends a buffer above
    /// the cap in several frames, which the server commits together, in
    /// either progress mode, with its queue in memory and with `sf_dir`. The
    /// exceptions are when `max_buf_size` sets the cap, and when the queue
    /// cannot hold the frames: see
    /// [`ErrorCode::BatchTooLarge`](crate::ErrorCode::BatchTooLarge). On
    /// any other connection, and with an `sf_dir` slot whose symbol file it
    /// could not write, it publishes a buffer as one frame: a flush whose
    /// encoded frame exceeds the cap fails with
    /// [`ErrorCode::BatchTooLarge`](crate::ErrorCode::BatchTooLarge) and
    /// publishes nothing. The value can change after a reconnect.
    #[cfg(feature = "sync-sender-qwp-ws")]
    pub fn effective_frame_cap(&self) -> Result<(usize, bool)> {
        let (server_max, sfa_frame_payload_cap) =
            self.qwp_ws_frame_cap_inputs().ok_or_else(|| {
                error::fmt!(
                    InvalidApiCall,
                    "effective_frame_cap is only supported for QWP/WebSocket senders."
                )
            })?;
        Ok(effective_hard_frame_cap(
            self.max_buf_size,
            server_max,
            sfa_frame_payload_cap,
        ))
    }

    /// Return the highest frame sequence number published locally by this
    /// QWP/WebSocket sender, or `None` if no frame has been published.
    ///
    /// After a flush that failed with
    /// [`ErrorCode::FlushAborted`](crate::ErrorCode::FlushAborted) this is
    /// the last frame published before that flush, or `None` if there was
    /// none: the frames of the failed flush are never reported as confirmed.
    /// [`Self::acked_fsn`] and [`Self::completed_fsn`] stay at or below it,
    /// also when the server commits a part of that flush by itself (at least
    /// as many rows of one table as its `qwp.max.uncommitted.rows`).
    ///
    /// This is a sender-stream watermark, not a process-global receipt.
    #[cfg(feature = "sync-sender-qwp-ws")]
    pub fn published_fsn(&self) -> Result<Option<u64>> {
        match &self.handler {
            SyncProtocolHandler::SyncQwpWs(state) => qwp_ws_published_fsn_background(state),
            SyncProtocolHandler::ManualQwpWs(state) => qwp_ws_published_fsn_manual(state),
            _ => Err(error::fmt!(
                InvalidApiCall,
                "published_fsn is only supported for QWP/WebSocket senders."
            )),
        }
    }

    /// Return the highest frame sequence number completed by server ACK or
    /// server-side reject-and-continue, or `None` if no frame has completed.
    /// In QWP/WebSocket durable ACK mode, ordinary OK frames do not advance
    /// this watermark; it advances once durable ACKs cover the frame.
    ///
    /// After [`Self::flush_and_get_fsn`] returns `Some(fsn)`, that publication
    /// boundary has completed once this method returns a value greater than or
    /// equal to `fsn`. Use [`Self::wait`] when you need an explicit
    /// [`AckLevel::Ok`], [`AckLevel::LocalDurable`], or
    /// [`AckLevel::Durable`] barrier, or [`Self::completed_fsn`] to poll a
    /// level without blocking. This method reports the watermark at the
    /// sender's configured trim level: local for `request_durable_ack=local`,
    /// replicated for `on`, `replicated`, or `local,replicated`, and
    /// acceptance for `off`.
    #[cfg(feature = "sync-sender-qwp-ws")]
    pub fn acked_fsn(&self) -> Result<Option<u64>> {
        match &self.handler {
            SyncProtocolHandler::SyncQwpWs(state) => qwp_ws_acked_fsn_background(state),
            SyncProtocolHandler::ManualQwpWs(state) => qwp_ws_acked_fsn_manual(state),
            _ => Err(error::fmt!(
                InvalidApiCall,
                "acked_fsn is only supported for QWP/WebSocket senders."
            )),
        }
    }

    /// Non-blocking completion watermark for `ack_level`: the polling
    /// counterpart to [`Self::wait`].
    ///
    /// * [`AckLevel::Ok`] reports the highest FSN completed by server ACK or
    ///   server-side reject-and-continue, as [`Self::acked_fsn`] describes it
    ///   (background progress mode; see below for manual mode). A covered
    ///   frame can therefore have been rejected: check
    ///   [`Self::poll_qwp_ws_error`] before treating coverage as delivery.
    /// * [`AckLevel::LocalDurable`] reports coverage on the server's own disk.
    ///   It requires a server running `cairo.commit.mode=adaptive` and a
    ///   sender opened with `request_durable_ack=local`.
    /// * [`AckLevel::Durable`] reports replication coverage. Like
    ///   [`Self::wait`] it requires QuestDB Enterprise and a sender opened with
    ///   `request_durable_ack=on`, `replicated`, or `local,replicated`.
    ///
    /// A durable level the sender was not opened for is rejected up front,
    /// ahead of any terminal error the sender holds, so a caller polling for
    /// durability cannot silently read a weaker watermark instead.
    /// [`Self::acked_fsn`] reports the watermark at the sender's configured
    /// level and is never rejected on that account.
    ///
    /// In background progress mode with durable ACKs `Ok` advances ahead of
    /// the durable level. Manual progress mode has no separate OK tracker, so
    /// there `Ok` and the durable level report the same completed watermark.
    ///
    /// An `Ok` read is never below a `Durable` read taken before it, but two
    /// calls are two snapshots: the background runner can advance `Durable`
    /// in between. Read `Durable` first if you need the pair ordered.
    ///
    /// Use this instead of [`Self::wait`] to keep doing other work rather
    /// than block until a boundary. It makes no progress itself: in manual
    /// mode the watermark only moves if the caller interleaves
    /// [`Self::drive_once`]. It also does not dispatch buffered server
    /// rejections to an installed error handler; that happens on
    /// [`Self::flush`], [`Self::flush_and_keep`], [`Self::flush_and_get_fsn`],
    /// [`Self::flush_and_keep_and_get_fsn`], [`Self::wait`],
    /// [`Self::drive_once`] and [`Self::close_drain`], and a caller that only
    /// polls between those can read them with [`Self::poll_qwp_ws_error`].
    /// QWP/WebSocket only; other protocols return `InvalidApiCall`.
    #[cfg(feature = "sync-sender-qwp-ws")]
    pub fn completed_fsn(&self, ack_level: AckLevel) -> Result<Option<u64>> {
        if !matches!(
            &self.handler,
            SyncProtocolHandler::SyncQwpWs(_) | SyncProtocolHandler::ManualQwpWs(_)
        ) {
            return Err(error::fmt!(
                InvalidApiCall,
                "completed_fsn is only supported for QWP/WebSocket senders."
            ));
        }
        self.check_durable_ack_opt_in(ack_level)?;
        self.qwp_ws_completed_fsn(ack_level)
    }

    /// Wait until every QWP/WebSocket frame published so far on this sender
    /// reaches `ack_level`, or until the wait makes no progress for `timeout`.
    ///
    /// This is the row-major counterpart to the column-major
    /// [`crate::BorrowedSender::wait`]: it takes the cumulative publication
    /// boundary ([`Self::published_fsn`]) and blocks until the requested
    /// completion watermark covers it.
    ///
    /// * [`AckLevel::Ok`] waits for the server to accept every published
    ///   frame.
    /// * [`AckLevel::LocalDurable`] waits until the server flushed the frames
    ///   to its own disk. It requires a server running
    ///   `cairo.commit.mode=adaptive` and a sender opened with
    ///   `request_durable_ack=local`.
    /// * [`AckLevel::Durable`] waits until the frames reached replication
    ///   storage. It requires QuestDB Enterprise and a sender opened with
    ///   `request_durable_ack=on`, `replicated`, or `local,replicated`.
    ///
    /// A durable level the sender was not opened for is rejected before
    /// checking whether any frame has been published.
    ///
    /// `timeout` is a **no-progress** deadline: it fires only if the ack
    /// watermark fails to advance for that long, so a steadily-progressing
    /// large batch keeps waiting. `Duration::ZERO` waits indefinitely. On
    /// expiry it returns an
    /// [`ErrorCode::FailoverRetry`](crate::ErrorCode::FailoverRetry)
    /// error and the published frames are retained for replay. If the sender
    /// is disconnected and reconnecting keeps failing, that error names the
    /// failure and carries its OIDC detail (`Error::oidc_error`) -- for
    /// example the `InteractionRequired` of a credential that needs a new
    /// sign-in.
    ///
    /// A terminal server rejection of a frame in the pending range, or a
    /// terminal transport/protocol failure, is returned as an error. Retriable
    /// server rejections reconnect and replay until the frame is acknowledged or
    /// the sender is stopped. A wait made from inside one of its OIDC auth's
    /// callbacks (e.g. a persistence-warning handler) returns a retryable
    /// provider error, and retains the publication, once this sender's
    /// reconnect is blocked on a token that the auth cannot supply until that
    /// callback returns. A wait on any other thread keeps waiting.
    /// When nothing has been published yet, a valid wait returns immediately.
    /// After a flush that failed with
    /// [`ErrorCode::FlushAborted`](crate::ErrorCode::FlushAborted) the wait
    /// covers the frames published before that flush, and succeeds once they
    /// reach `ack_level`.
    /// QWP/WebSocket only; other protocols return `InvalidApiCall`. In manual
    /// progress mode this also drives WebSocket progress while waiting.
    #[cfg(feature = "sync-sender-qwp-ws")]
    pub fn wait(&mut self, ack_level: AckLevel, timeout: Duration) -> Result<()> {
        let result = self.wait_inner(ack_level, timeout);
        let drain_result = self.drain_qwp_ws_error_notifications();
        result.and(drain_result)
    }

    #[cfg(feature = "sync-sender-qwp-ws")]
    fn wait_inner(&mut self, ack_level: AckLevel, timeout: Duration) -> Result<()> {
        if !matches!(
            &self.handler,
            SyncProtocolHandler::SyncQwpWs(_) | SyncProtocolHandler::ManualQwpWs(_)
        ) {
            return Err(error::fmt!(
                InvalidApiCall,
                "wait is only supported for QWP/WebSocket senders."
            ));
        }

        self.check_durable_ack_opt_in(ack_level)?;

        let Some(boundary) = self.published_fsn()? else {
            return Ok(());
        };

        // No-progress deadline: reset whenever the completion watermark
        // advances, so it only fires when the peer stays alive yet silent.
        let mut deadline_anchor = Instant::now();
        let mut last_completed: Option<u64> = None;

        loop {
            let completed = self.qwp_ws_completed_fsn(ack_level)?;
            if completed.is_some_and(|fsn| fsn >= boundary) {
                return Ok(());
            }
            // This wait may be running inside an auth callback (e.g. a
            // persistence warning) whose return this sender's reconnect needs.
            // Reject it instead of parking the callback forever. A connected
            // sender, or a wait on any other thread, is unaffected. The
            // publication remains queued for replay.
            let provider = match &self.handler {
                SyncProtocolHandler::SyncQwpWs(state) => state.token_provider.as_ref(),
                SyncProtocolHandler::ManualQwpWs(state) => state.token_provider.as_ref(),
                _ => None,
            };
            if let Some(err) = provider.and_then(|provider| provider.callback_wait_error()) {
                return Err(err);
            }
            if completed != last_completed {
                last_completed = completed;
                deadline_anchor = Instant::now();
            }
            if !timeout.is_zero() && deadline_anchor.elapsed() >= timeout {
                let (reconnect_failure, mode) = match &self.handler {
                    SyncProtocolHandler::SyncQwpWs(state) => (
                        qwp_ws_reconnect_failure_background(state),
                        QwpWsProgress::Background,
                    ),
                    SyncProtocolHandler::ManualQwpWs(state) => (
                        qwp_ws_reconnect_failure_manual(state),
                        QwpWsProgress::Manual,
                    ),
                    _ => (None, QwpWsProgress::Background),
                };
                return Err(qwp_ws_wait_timeout(
                    ack_level,
                    timeout,
                    boundary,
                    completed,
                    reconnect_failure.as_ref(),
                    mode,
                ));
            }

            match &mut self.handler {
                SyncProtocolHandler::ManualQwpWs(state) => {
                    if !qwp_ws_drive_once(state)? {
                        qwp_ws_sleep_until(None);
                    }
                }
                SyncProtocolHandler::SyncQwpWs(_) => qwp_ws_sleep_until(None),
                _ => unreachable!("QWP/WebSocket handler was checked above"),
            }
        }
    }

    /// Refuse a durable level the sender was not opened for.
    #[cfg(feature = "sync-sender-qwp-ws")]
    fn check_durable_ack_opt_in(&self, ack_level: AckLevel) -> Result<()> {
        let tiers = match &self.handler {
            SyncProtocolHandler::SyncQwpWs(state) => state.request_durable_ack,
            SyncProtocolHandler::ManualQwpWs(state) => state.request_durable_ack,
            _ => unreachable!("QWP/WebSocket handler was checked above"),
        };
        tiers.check_ack_level(ack_level)
    }

    /// Completion watermark for `ack_level` across both QWP/WebSocket progress
    /// modes. `Ok` tracks completion at the OK level; the durable levels track
    /// the durable ACK the sender trims on. Terminal failures surface here as
    /// an `Err`.
    #[cfg(feature = "sync-sender-qwp-ws")]
    fn qwp_ws_completed_fsn(&self, ack_level: AckLevel) -> Result<Option<u64>> {
        match &self.handler {
            SyncProtocolHandler::SyncQwpWs(state) => match ack_level {
                AckLevel::Ok => qwp_ws_ok_fsn_background(state),
                AckLevel::Durable | AckLevel::LocalDurable => qwp_ws_acked_fsn_background(state),
            },
            SyncProtocolHandler::ManualQwpWs(state) => match ack_level {
                AckLevel::Ok => qwp_ws_ok_fsn_manual(state),
                AckLevel::Durable | AckLevel::LocalDurable => qwp_ws_acked_fsn_manual(state),
            },
            _ => unreachable!("QWP/WebSocket handler was checked above"),
        }
    }

    /// Poll the next structured QWP/WebSocket server error observed by this
    /// sender.
    ///
    /// This reports QWP server non-OK responses and WebSocket protocol
    /// violations. It remains usable after the sender has halted so
    /// callers can inspect the error that made it terminal.
    #[cfg(feature = "sync-sender-qwp-ws")]
    pub fn poll_qwp_ws_error(&mut self) -> Result<Option<QwpWsSenderError>> {
        match &mut self.handler {
            SyncProtocolHandler::SyncQwpWs(state) => qwp_ws_poll_sender_error_background(state),
            SyncProtocolHandler::ManualQwpWs(state) => qwp_ws_poll_sender_error_manual(state),
            _ => Err(error::fmt!(
                InvalidApiCall,
                "poll_qwp_ws_error is only supported for QWP/WebSocket senders."
            )),
        }
    }

    /// Return the structured QWP/WebSocket diagnostic that halted this sender,
    /// if terminalization was caused by a QWP/WebSocket server or protocol
    /// error.
    ///
    /// Unlike [`Sender::poll_qwp_ws_error`], this does not consume the diagnostic.
    #[cfg(feature = "sync-sender-qwp-ws")]
    #[doc(hidden)]
    pub fn qwp_ws_terminal_error(&self) -> Result<Option<QwpWsSenderError>> {
        match &self.handler {
            SyncProtocolHandler::SyncQwpWs(state) => qwp_ws_terminal_sender_error_background(state),
            SyncProtocolHandler::ManualQwpWs(state) => qwp_ws_terminal_sender_error_manual(state),
            _ => Err(error::fmt!(
                InvalidApiCall,
                "qwp_ws_terminal_error is only supported for QWP/WebSocket senders."
            )),
        }
    }

    /// Return how many QWP/WebSocket structured diagnostics were dropped
    /// because the sender's unified bounded diagnostic log was full.
    ///
    /// The same log feeds [`Sender::poll_qwp_ws_error`] and
    /// `QwpWsErrorHandler` notification delivery through independent cursors.
    /// A diagnostic is retained until both cursors have consumed it, so a
    /// lagging cursor can cause later diagnostics to overwrite unread entries
    /// and increment this count.
    #[cfg(feature = "sync-sender-qwp-ws")]
    pub fn qwp_ws_errors_dropped(&self) -> Result<u64> {
        match &self.handler {
            SyncProtocolHandler::SyncQwpWs(state) => qwp_ws_sender_errors_dropped_background(state),
            SyncProtocolHandler::ManualQwpWs(state) => qwp_ws_sender_errors_dropped_manual(state),
            _ => Err(error::fmt!(
                InvalidApiCall,
                "qwp_ws_errors_dropped is only supported for QWP/WebSocket senders."
            )),
        }
    }

    /// Snapshot the QWP/WebSocket sender's lifetime totals.
    ///
    /// Mirrors the `getTotal*` counters on Java's `QwpWebSocketSender` so the
    /// QuestDB Enterprise e2e harness (questdb-ent/e2e) can read identical
    /// signals across language bindings. See [`QwpWsTotals`] for the field
    /// list. Returns `InvalidApiCall` for non-QWP/WebSocket senders.
    #[cfg(feature = "sync-sender-qwp-ws")]
    pub fn qwp_ws_totals(&self) -> Result<QwpWsTotals> {
        let counters = match &self.handler {
            SyncProtocolHandler::SyncQwpWs(state) => qwp_ws_counters_background(state)?,
            SyncProtocolHandler::ManualQwpWs(state) => qwp_ws_counters_manual(state)?,
            _ => {
                return Err(error::fmt!(
                    InvalidApiCall,
                    "qwp_ws_totals is only supported for QWP/WebSocket senders."
                ));
            }
        };
        Ok(counters.into())
    }

    /// Drive one QWP/WebSocket progress step when the sender was built with
    /// [`QwpWsProgress::Manual`].
    ///
    /// One call performs, in order:
    /// - send at most one queued frame;
    /// - drain all ready response frames from the transport (acks, durable
    ///   acks, rejects), applying their effects on local store state;
    /// - perform at most one bounded storage-maintenance step (provision a
    ///   missing hot spare or trim one fully-acked sealed segment) when
    ///   Store-and-Forward is configured;
    /// - send a durable-ACK keepalive only if nothing above produced
    ///   progress and one is due.
    ///
    /// Returns `Ok(true)` if any of those steps produced progress and
    /// `Ok(false)` when the call was idle. Manual schedulers should keep
    /// calling `drive_once` until it returns `false` before parking, since the
    /// receive drain and storage maintenance are paced one unit per call:
    /// hot-spare provisioning and segment trim each take their own call, so a
    /// large ACK can free segment-cap headroom over several `drive_once`
    /// turns.
    #[cfg(feature = "sync-sender-qwp-ws")]
    pub fn drive_once(&mut self) -> Result<bool> {
        let result = match &mut self.handler {
            SyncProtocolHandler::ManualQwpWs(state) => qwp_ws_drive_once(state),
            SyncProtocolHandler::SyncQwpWs(_) => {
                return Err(error::fmt!(
                    InvalidApiCall,
                    "drive_once is only supported when qwp_ws_progress is manual."
                ));
            }
            _ => {
                return Err(error::fmt!(
                    InvalidApiCall,
                    "drive_once is only supported for QWP/WebSocket senders."
                ));
            }
        };
        let drain_result = self.drain_qwp_ws_error_notifications();
        let progressed = result?;
        drain_result?;
        Ok(progressed)
    }

    /// Stop accepting new QWP/WebSocket publications and wait for all already
    /// published frames to complete. After a flush that failed with
    /// [`ErrorCode::FlushAborted`](crate::ErrorCode::FlushAborted) these are
    /// the frames published before that flush: the frames of the failed flush
    /// are dropped. With `sf_dir` a wait that succeeds then leaves the slot
    /// empty. What of the failed flush may still be committed, and how to
    /// flush its buffer again, is told at `FlushAborted`.
    ///
    /// The wait is bounded by the QWP/WebSocket `close_flush_timeout_millis`
    /// setting. Its default is 5000 ms, matching the Java sender. Values less
    /// than or equal to zero skip the wait. When the deadline passes, the
    /// error says how many published frames are not confirmed. Without `sf_dir`
    /// they are dropped with the sender: call [`Self::wait`] before closing,
    /// raise `close_flush_timeout_millis`, or use `sf_dir`. With `sf_dir` they
    /// stay in the slot and the next sender on the slot sends them. After a
    /// flush that failed with `FlushAborted`, in background progress mode, the
    /// error can instead say that the flushes before it are confirmed and the
    /// connection was still closing: drop the sender then. If the
    /// deadline passes while the sender is disconnected and reconnecting keeps
    /// failing, in either progress mode, the error names that failure and
    /// carries its OIDC detail (`Error::oidc_error`).
    #[cfg(feature = "sync-sender-qwp-ws")]
    pub fn close_drain(&mut self) -> Result<()> {
        let result = match &mut self.handler {
            SyncProtocolHandler::SyncQwpWs(state) => qwp_ws_close_drain_background(state),
            SyncProtocolHandler::ManualQwpWs(state) => qwp_ws_close_drain_manual(state),
            _ => Err(error::fmt!(
                InvalidApiCall,
                "close_drain is only supported for QWP/WebSocket senders."
            )),
        };
        let drain_result = if matches!(
            &self.handler,
            SyncProtocolHandler::SyncQwpWs(_) | SyncProtocolHandler::ManualQwpWs(_)
        ) {
            self.drain_qwp_ws_error_notifications()
        } else {
            Ok(())
        };
        if result
            .as_ref()
            .is_err_and(|err| matches!(err.code(), crate::ErrorCode::SocketError))
        {
            self.connected = false;
        }
        result.and(drain_result)
    }

    /// Tell whether the sender is no longer usable and must be dropped.
    ///
    /// Returns `true` after an unrecoverable failure. For ILP-over-TCP this
    /// is any socket error. For QWP/WebSocket this also covers a server
    /// rejection or protocol violation that latches the publication
    /// lifecycle to its terminal state, and a flush that failed with
    /// [`ErrorCode::FlushAborted`](crate::ErrorCode::FlushAborted): that
    /// sender takes no more flushes, and still delivers the ones before the
    /// failed one until it is dropped. ILP-over-HTTP and QWP/UDP never
    /// transition into a permanently-unusable state and always return
    /// `false`.
    ///
    /// In QWP/WebSocket manual progress mode the answer only refreshes when
    /// the user drives the sender (`drive_once` / `flush`), since no
    /// background thread is observing the transport.
    #[must_use]
    pub fn must_close(&self) -> bool {
        if !self.connected {
            return true;
        }
        #[cfg(feature = "sync-sender-qwp-ws")]
        match &self.handler {
            SyncProtocolHandler::SyncQwpWs(state) => return qwp_ws_is_terminal_background(state),
            SyncProtocolHandler::ManualQwpWs(state) => return qwp_ws_is_terminal_manual(state),
            _ => {}
        }
        false
    }

    /// Test-only: the position that the queue of a QWP/WebSocket sender has
    /// confirmed, frames of a flush that failed part way included, which
    /// [`Self::acked_fsn`] does not report.
    #[cfg(all(test, feature = "sync-sender-qwp-ws"))]
    pub(crate) fn qwp_ws_queue_completed_fsn(&self) -> Option<u64> {
        match &self.handler {
            SyncProtocolHandler::SyncQwpWs(state) => {
                qwp_ws_queue_completed_fsn_for_test_background(state).unwrap()
            }
            SyncProtocolHandler::ManualQwpWs(state) => {
                qwp_ws_queue_completed_fsn_for_test_manual(state)
            }
            _ => None,
        }
    }

    /// Test-only non-blocking view of whether a background QWP/WebSocket
    /// store-and-forward sender has no undelivered published frames.
    /// Non-QWP/WebSocket handlers and terminal background handlers report
    /// `true`. Retained for the standalone sender regression test after the
    /// pooled row reaper that consumed it was removed.
    #[cfg(all(test, feature = "sync-sender-qwp-ws"))]
    pub(crate) fn sfa_fully_delivered(&self, durable: bool) -> bool {
        let SyncProtocolHandler::SyncQwpWs(state) = &self.handler else {
            return true;
        };
        if qwp_ws_is_terminal_background(state) {
            return true;
        }
        let Ok(Some(published)) = qwp_ws_published_fsn_background(state) else {
            return true;
        };
        let watermark = if durable {
            qwp_ws_acked_fsn_background(state)
        } else {
            qwp_ws_ok_fsn_background(state)
        };
        matches!(watermark, Ok(Some(w)) if w >= published)
    }

    /// Returns the sender's configured transport protocol.
    pub fn protocol(&self) -> Protocol {
        self.protocol
    }

    /// Returns the sender's protocol version.
    ///
    /// The returned value may be explicitly configured, auto-detected, or a
    /// transport-defined default. Interpret it together with [`Sender::protocol`]
    /// and [`ProtocolVersion`]. For QWP/UDP this reports the QWP datagram
    /// version, currently represented as [`ProtocolVersion::V1`]; it is not an
    /// ILP feature version.
    pub fn protocol_version(&self) -> ProtocolVersion {
        self.protocol_version
    }

    /// Return the sender's maxinum name length of any column or table name.
    /// This is either set explicitly when constructing the sender,
    /// or the default value of 127.
    /// When unset and using protocol version 2 over HTTP, the value is read
    /// from the server from the `cairo.max.file.name.length` setting in
    /// `server.conf` which defaults to 127.
    pub fn max_name_len(&self) -> usize {
        self.max_name_len
    }

    #[inline(always)]
    fn check_protocol_version(&self, version: ProtocolVersion) -> Result<()> {
        if self.protocol_version != version {
            return Err(error::fmt!(
                ProtocolVersionError,
                "Attempting to send with protocol version {} \
                but the sender is configured to use protocol version {}",
                version,
                self.protocol_version
            ));
        }
        Ok(())
    }
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn qwp_ws_deadline_expired(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|deadline| Instant::now() >= deadline)
}

#[cfg(feature = "sync-sender-qwp-ws")]
fn qwp_ws_sleep_until(deadline: Option<Instant>) {
    const PARK: Duration = Duration::from_micros(50);
    if qwp_ws_deadline_expired(deadline) {
        return;
    }
    let sleep_for = deadline
        .map(|deadline| deadline.saturating_duration_since(Instant::now()).min(PARK))
        .unwrap_or(PARK);
    if !sleep_for.is_zero() {
        std::thread::sleep(sleep_for);
    }
}

/// Error for a [`Sender::wait`] that made no ack progress within its
/// no-progress `timeout`. Classified [`ErrorCode::FailoverRetry`]: the
/// published frames are retained -- a background sender's runner keeps
/// delivering them, a manual-progress one delivers them while it is driven --
/// so recover by retrying `wait()` until it returns `Ok`, not by re-flushing,
/// which would duplicate the rows. While the sender is disconnected it names
/// why reconnecting keeps failing, with that failure's OIDC detail. Mirrors the
/// column-major store-and-forward wait.
#[cfg(feature = "sync-sender-qwp-ws")]
fn qwp_ws_wait_timeout(
    ack_level: AckLevel,
    timeout: Duration,
    boundary: u64,
    completed: Option<u64>,
    reconnect_failure: Option<&crate::Error>,
    mode: QwpWsProgress,
) -> crate::Error {
    let level = match ack_level {
        AckLevel::Ok => "ok",
        AckLevel::Durable => "durable",
        AckLevel::LocalDurable => "local durable",
    };
    ack_wait_timeout_error(
        &format!("QWP/WebSocket wait({level})"),
        timeout,
        boundary,
        completed,
        reconnect_failure,
        mode,
    )
}
