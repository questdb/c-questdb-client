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

//! HTTP `Authorization` header construction for the QWP read endpoint.
//!
//! Mirrors the Java client's three modes — Basic, Bearer/OIDC, and a
//! verbatim escape hatch — and rejects any combination as a config error.

use base64ct::{Base64, Encoding};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Result, fmt};

/// Authentication mode for the WebSocket upgrade request.
///
/// All three forms produce a single `Authorization` header value; the
/// server (which shares its user store with the Postgres wire protocol)
/// validates from there. Modes are mutually exclusive — see
/// [`AuthMode::from_parts`].
///
/// `Debug` redacts credential fields as `"<redacted>"`. Call
/// [`AuthMode::zeroize_secrets`] to scrub credential buffers before dropping
/// (this type intentionally does not implement `Drop` to preserve questdb-rs
/// 7.x destructuring compatibility).
#[derive(Clone, PartialEq, Eq)]
pub enum AuthMode {
    /// No `Authorization` header sent.
    None,
    /// HTTP Basic: `Basic base64(user:password)`.
    Basic { username: String, password: String },
    /// `Bearer <token>`. Carries either an OIDC access token or a
    /// QuestDB REST token — the server's `EntHttpAuthenticator` routes
    /// both `Bearer` and `Token` schemes through the same validator
    /// (REST token check first, OIDC fallback), so a single client-side
    /// mode covers both server-side identity sources.
    Bearer { token: String },
    /// Escape hatch: emit the value as-is.
    Verbatim { value: String },
}

impl std::fmt::Debug for AuthMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthMode::None => f.write_str("None"),
            AuthMode::Basic { .. } => f
                .debug_struct("Basic")
                .field("username", &"<redacted>")
                .field("password", &"<redacted>")
                .finish(),
            AuthMode::Bearer { .. } => f
                .debug_struct("Bearer")
                .field("token", &"<redacted>")
                .finish(),
            AuthMode::Verbatim { .. } => f
                .debug_struct("Verbatim")
                .field("value", &"<redacted>")
                .finish(),
        }
    }
}

impl AuthMode {
    /// Scrub credential buffers in place using `zeroize`.
    pub fn zeroize_secrets(&mut self) {
        match self {
            AuthMode::None => {}
            AuthMode::Basic { username, password } => {
                username.zeroize();
                password.zeroize();
            }
            AuthMode::Bearer { token } => {
                token.zeroize();
            }
            AuthMode::Verbatim { value } => {
                value.zeroize();
            }
        }
    }

    /// Build from connect-string fragments. At most one may be set.
    pub fn from_parts(
        username: Option<&str>,
        password: Option<&str>,
        token: Option<&str>,
        verbatim: Option<&str>,
    ) -> Result<Self> {
        let basic_partial = username.is_some() ^ password.is_some();
        if basic_partial {
            return Err(fmt!(
                ConfigError,
                "Basic auth requires both \"username\" and \"password\""
            ));
        }
        let basic_set = username.is_some() && password.is_some();
        let token_set = token.is_some();
        let verbatim_set = verbatim.is_some();
        let count = (basic_set as u8) + (token_set as u8) + (verbatim_set as u8);
        if count > 1 {
            return Err(fmt!(
                ConfigError,
                "Auth modes are mutually exclusive; pick at most one of (username/password), token, or auth"
            ));
        }
        if basic_set {
            let user = username.unwrap();
            let pass = password.unwrap();
            // The server splits the decoded credential on the first ':',
            // so a ':' in the username silently re-partitions the pair
            // (e.g. "admin:override" + "real" → user="admin",
            // password="override:real"). Reject it client-side rather
            // than ship a header whose meaning depends on which colon
            // the server picks.
            if user.contains(':') {
                return Err(fmt!(AuthError, "Basic auth username must not contain ':'"));
            }
            reject_control_bytes(user, "Basic auth username")?;
            reject_control_bytes(pass, "Basic auth password")?;
            return Ok(AuthMode::Basic {
                username: user.to_string(),
                password: pass.to_string(),
            });
        }
        if let Some(t) = token {
            reject_control_bytes(t, "Bearer token")?;
            return Ok(AuthMode::Bearer {
                token: t.to_string(),
            });
        }
        if let Some(v) = verbatim {
            reject_control_bytes(v, "verbatim auth value")?;
            return Ok(AuthMode::Verbatim {
                value: v.to_string(),
            });
        }
        Ok(AuthMode::None)
    }

    /// Re-run [`from_parts`](Self::from_parts)' per-variant content
    /// checks against a constructed `AuthMode`. Used by
    /// [`ReaderConfig::validate`](crate::egress::ReaderConfig::validate)
    /// as a defensive recheck against post-parse field mutation:
    /// `ReaderConfig::auth` is `pub`, so a caller can replace the
    /// parsed `AuthMode` with one whose contents were never validated
    /// (e.g. a `Verbatim` value carrying CRLF, smuggling an
    /// `Authorization`/header into the WS upgrade). Catching that
    /// here keeps the parse-time guards and the connect-time guards
    /// in lockstep.
    pub(crate) fn validate(&self) -> Result<()> {
        match self {
            AuthMode::None => Ok(()),
            AuthMode::Basic { username, password } => {
                if username.contains(':') {
                    return Err(fmt!(AuthError, "Basic auth username must not contain ':'"));
                }
                reject_control_bytes(username, "Basic auth username")?;
                reject_control_bytes(password, "Basic auth password")?;
                Ok(())
            }
            AuthMode::Bearer { token } => reject_control_bytes(token, "Bearer token"),
            AuthMode::Verbatim { value } => reject_control_bytes(value, "verbatim auth value"),
        }
    }

    /// Render the `Authorization` header value, if any.
    pub fn header_value(&self) -> Option<String> {
        match self {
            AuthMode::None => None,
            AuthMode::Basic { username, password } => {
                let pair = Zeroizing::new(format!("{}:{}", username, password));
                let encoded = Zeroizing::new(Base64::encode_string(pair.as_bytes()));
                Some(format!("Basic {}", encoded.as_str()))
            }
            AuthMode::Bearer { token } => Some(format!("Bearer {}", token)),
            AuthMode::Verbatim { value } => Some(value.clone()),
        }
    }
}

fn reject_control_bytes(s: &str, what: &str) -> Result<()> {
    if let Some(b) = s.bytes().find(|&b| b < 0x20 || b == 0x7F) {
        return Err(fmt!(
            AuthError,
            "{} must not contain control byte 0x{:02X}",
            what,
            b
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;

    #[test]
    fn none_when_nothing_set() {
        let m = AuthMode::from_parts(None, None, None, None).unwrap();
        assert_eq!(m, AuthMode::None);
        assert_eq!(m.header_value(), None);
    }

    #[test]
    fn basic_header_format() {
        let m = AuthMode::from_parts(Some("admin"), Some("quest"), None, None).unwrap();
        // base64("admin:quest") = YWRtaW46cXVlc3Q=
        assert_eq!(m.header_value().unwrap(), "Basic YWRtaW46cXVlc3Q=");
    }

    #[test]
    fn bearer_header_format() {
        let m = AuthMode::from_parts(None, None, Some("eyJhbGciOi"), None).unwrap();
        assert_eq!(m.header_value().unwrap(), "Bearer eyJhbGciOi");
    }

    #[test]
    fn verbatim_header_format() {
        let m = AuthMode::from_parts(None, None, None, Some("Custom xyz")).unwrap();
        assert_eq!(m.header_value().unwrap(), "Custom xyz");
    }

    #[test]
    fn basic_partial_rejected() {
        let err = AuthMode::from_parts(Some("u"), None, None, None).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        let err = AuthMode::from_parts(None, Some("p"), None, None).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[test]
    fn mutually_exclusive() {
        let err = AuthMode::from_parts(Some("u"), Some("p"), Some("t"), None).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        let err = AuthMode::from_parts(None, None, Some("t"), Some("v")).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        let err = AuthMode::from_parts(Some("u"), Some("p"), None, Some("v")).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    #[test]
    fn token_with_newline_rejected() {
        let err = AuthMode::from_parts(None, None, Some("a\nb"), None).unwrap_err();
        assert_eq!(err.code(), ErrorCode::AuthError);
    }

    #[test]
    fn verbatim_with_cr_rejected() {
        let err = AuthMode::from_parts(None, None, None, Some("a\rb")).unwrap_err();
        assert_eq!(err.code(), ErrorCode::AuthError);
    }

    #[test]
    fn basic_username_with_colon_rejected() {
        let err =
            AuthMode::from_parts(Some("admin:override"), Some("realpass"), None, None).unwrap_err();
        assert_eq!(err.code(), ErrorCode::AuthError);
    }

    #[test]
    fn basic_username_with_control_byte_rejected() {
        for bad in ["a\nb", "a\rb", "a\0b", "a\tb", "a\x7Fb", "a\x01b"] {
            let err = AuthMode::from_parts(Some(bad), Some("p"), None, None).unwrap_err();
            assert_eq!(
                err.code(),
                ErrorCode::AuthError,
                "expected reject for {bad:?}"
            );
        }
    }

    #[test]
    fn basic_password_with_control_byte_rejected() {
        for bad in ["a\nb", "a\rb", "a\0b", "a\x7Fb", "a\x01b"] {
            let err = AuthMode::from_parts(Some("u"), Some(bad), None, None).unwrap_err();
            assert_eq!(
                err.code(),
                ErrorCode::AuthError,
                "expected reject for {bad:?}"
            );
        }
    }

    #[test]
    fn token_with_control_byte_rejected() {
        for bad in ["a\0b", "a\x01b", "a\x7Fb"] {
            let err = AuthMode::from_parts(None, None, Some(bad), None).unwrap_err();
            assert_eq!(
                err.code(),
                ErrorCode::AuthError,
                "expected reject for {bad:?}"
            );
        }
    }

    #[test]
    fn verbatim_with_control_byte_rejected() {
        for bad in ["a\0b", "a\x01b", "a\x7Fb"] {
            let err = AuthMode::from_parts(None, None, None, Some(bad)).unwrap_err();
            assert_eq!(
                err.code(),
                ErrorCode::AuthError,
                "expected reject for {bad:?}"
            );
        }
    }

    #[test]
    fn basic_high_bytes_accepted() {
        let m = AuthMode::from_parts(Some("üser"), Some("päss"), None, None).unwrap();
        assert!(matches!(m, AuthMode::Basic { .. }));
    }

    fn assert_zeroized_string_scrubbed(s: &mut String, prev_len: usize) {
        assert!(s.is_empty());
        assert!(s.capacity() >= prev_len);
        // SAFETY: `String::zeroize` writes 0u8 across `0..capacity` before setting `len` to 0,
        // so `spare_capacity_mut()[..prev_len]` is initialized to 0u8 with full-allocation
        // provenance. We only read those bytes and leave `len == 0`.
        let scrubbed_all_zero = unsafe {
            s.as_mut_vec().spare_capacity_mut()[..prev_len]
                .iter()
                .all(|b| b.assume_init() == 0)
        };
        assert!(scrubbed_all_zero);
    }

    #[test]
    fn debug_redacts_all_secret_variants() {
        let basic = AuthMode::from_parts(Some("secret_user"), Some("secret_pw"), None, None)
            .expect("basic");
        let dbg_basic = format!("{basic:?}");
        assert!(!dbg_basic.contains("secret_user"), "got: {dbg_basic}");
        assert!(!dbg_basic.contains("secret_pw"), "got: {dbg_basic}");
        assert!(dbg_basic.contains("<redacted>"), "got: {dbg_basic}");

        let bearer =
            AuthMode::from_parts(None, None, Some("secret_jwt_tok"), None).expect("bearer");
        let dbg_bearer = format!("{bearer:?}");
        assert!(!dbg_bearer.contains("secret_jwt_tok"), "got: {dbg_bearer}");
        assert!(dbg_bearer.contains("<redacted>"), "got: {dbg_bearer}");

        let verbatim =
            AuthMode::from_parts(None, None, None, Some("Custom secret_hdr")).expect("verbatim");
        let dbg_verbatim = format!("{verbatim:?}");
        assert!(!dbg_verbatim.contains("secret_hdr"), "got: {dbg_verbatim}");
        assert!(dbg_verbatim.contains("<redacted>"), "got: {dbg_verbatim}");

        assert_eq!(format!("{:?}", AuthMode::None), "None");
    }

    #[test]
    fn zeroize_secrets_scrubs_backing_memory() {
        let mut basic =
            AuthMode::from_parts(Some("alice_user"), Some("super_secret_pw"), None, None)
                .expect("basic");
        let user_len = "alice_user".len();
        let pw_len = "super_secret_pw".len();
        basic.zeroize_secrets();
        if let AuthMode::Basic {
            mut username,
            mut password,
        } = basic
        {
            assert_zeroized_string_scrubbed(&mut username, user_len);
            assert_zeroized_string_scrubbed(&mut password, pw_len);
        } else {
            panic!("expected Basic");
        }

        let mut bearer =
            AuthMode::from_parts(None, None, Some("tok_secret_12345"), None).expect("bearer");
        let tok_len = "tok_secret_12345".len();
        bearer.zeroize_secrets();
        if let AuthMode::Bearer { mut token } = bearer {
            assert_zeroized_string_scrubbed(&mut token, tok_len);
        } else {
            panic!("expected Bearer");
        }

        let mut verbatim =
            AuthMode::from_parts(None, None, None, Some("ApiKey xyz_secret")).expect("verbatim");
        let verb_len = "ApiKey xyz_secret".len();
        verbatim.zeroize_secrets();
        if let AuthMode::Verbatim { mut value } = verbatim {
            assert_zeroized_string_scrubbed(&mut value, verb_len);
        } else {
            panic!("expected Verbatim");
        }
    }
}
