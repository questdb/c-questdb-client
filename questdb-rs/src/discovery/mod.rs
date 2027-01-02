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

//! Coordinator-backed topology discovery for QWP clients.

pub(crate) mod abort;
pub(crate) mod client;
pub(crate) mod config;
pub(crate) mod cursor;
pub(crate) mod dns;
pub(crate) mod hub;
pub(crate) mod json;
pub(crate) mod os_wait;
#[cfg(feature = "sync-reader-qwp-ws")]
pub(crate) mod router;
pub(crate) mod seam;
pub(crate) mod tls;
pub(crate) mod types;
pub(crate) mod watch_state;
pub(crate) mod wire;
pub(crate) mod ws_transport;
pub(crate) mod x509;

#[cfg(test)]
mod loopback_tests;

// Seam 1-3 frozen re-exports.
#[allow(unused_imports)]
pub(crate) use abort::{AbortWaitOutcome, LookupAbortHandle, WakeRegistration};
#[allow(unused_imports)]
pub(crate) use client::CoordinatorDiscoveryClient;
#[allow(unused_imports)]
pub(crate) use seam::{
    DialTarget, DialedSocket, DiscoveryClient, WatchHandle, WatchListener, WatchNotification,
};
#[allow(unused_imports)]
pub(crate) use types::{
    Binding, CoordinatorEndpoint, Cursor, CursorRelation, DiscoveryConfig, DiscoveryOutcome,
    DiscoveryServer, DiscoveryServerRole, DiscoverySnapshot, DiscoveryTlsPaths, DiscoveryWarnEvent,
    GrantRef, Incarnation, IntentRef, ObservedScopePins, ParsedQwpOrigin, PrimaryProjection,
    ReasonCode, Scope, ScopePins, ServerKey, TlsPeerName, WireErrorCode, ZonePolicy,
    validate_cursor_progression, validate_historical_prefix, validate_outbound_http_header,
    validate_outbound_http_host, validate_outbound_http_path, warn_discovery_throttled,
};
