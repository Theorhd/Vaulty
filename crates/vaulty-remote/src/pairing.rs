use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use rand_core::{OsRng, RngCore};
use subtle::ConstantTimeEq;
use vaulty_core::ipc::{PairingSessionDto, RedactedString};

use crate::error::RemoteError;
use crate::state_store::{constant_time_eq_hex, generate_random_hex, sha256_hex, unix_now};

const MAX_PIN_ATTEMPTS: u8 = 3;

struct PairingSession {
    pin: RedactedString,
    profile: String,
    expires_at_unix: u64,
    attempts_remaining: u8,
}

/// Manages a closed-by-default, single-use, attempt-limited 6-digit pairing PIN window.
pub struct PairingManager {
    session: Mutex<Option<PairingSession>>,
}

impl Default for PairingManager {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for PairingManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self.session.lock().unwrap_or_else(|p| p.into_inner());
        match guard.as_ref() {
            Some(session) => f
                .debug_struct("PairingManager")
                .field(
                    "open",
                    &(unix_now() < session.expires_at_unix && session.attempts_remaining > 0),
                )
                .field("profile", &session.profile)
                .field("expires_at_unix", &session.expires_at_unix)
                .field("attempts_remaining", &session.attempts_remaining)
                .field("pin", &"[REDACTED]")
                .finish(),
            None => f
                .debug_struct("PairingManager")
                .field("open", &false)
                .finish(),
        }
    }
}

impl PairingManager {
    /// Creates a new `PairingManager` in the closed state.
    #[must_use]
    pub fn new() -> Self {
        Self {
            session: Mutex::new(None),
        }
    }

    /// Opens a pairing window for `profile` with a CSPRNG 6-digit PIN and 3 max attempts.
    pub fn start_pairing(
        &self,
        profile: &str,
        public_mcp_url: Option<String>,
        ttl_secs: u64,
    ) -> PairingSessionDto {
        let pin = generate_pin();
        let expires_at_unix = unix_now().saturating_add(ttl_secs);

        let mut guard = self.session.lock().unwrap_or_else(|p| p.into_inner());
        *guard = Some(PairingSession {
            pin: pin.clone(),
            profile: profile.to_string(),
            expires_at_unix,
            attempts_remaining: MAX_PIN_ATTEMPTS,
        });

        PairingSessionDto {
            pin,
            public_mcp_url,
            profile: profile.to_string(),
            expires_at_unix,
        }
    }

    /// Returns `true` if a pairing window is currently active, non-expired, and has attempts left.
    #[must_use]
    pub fn is_open(&self) -> bool {
        let guard = self.session.lock().unwrap_or_else(|p| p.into_inner());
        guard.as_ref().is_some_and(|session| {
            unix_now() < session.expires_at_unix && session.attempts_remaining > 0
        })
    }

    /// Returns the profile associated with the currently open pairing window, if any.
    #[must_use]
    pub fn active_profile(&self) -> Option<String> {
        let guard = self.session.lock().unwrap_or_else(|p| p.into_inner());
        guard.as_ref().and_then(|session| {
            if unix_now() < session.expires_at_unix && session.attempts_remaining > 0 {
                Some(session.profile.clone())
            } else {
                None
            }
        })
    }

    /// Verifies `candidate` in constant time, consuming/closing the window on success
    /// or locking out after 3 failed attempts.
    pub fn verify_pin(&self, candidate: &str) -> Result<String, RemoteError> {
        let mut guard = self
            .session
            .lock()
            .map_err(|_| RemoteError::Internal("pairing lock poisoned".into()))?;
        let Some(session) = guard.as_mut() else {
            return Err(RemoteError::Forbidden("pairing window is closed".into()));
        };

        if unix_now() >= session.expires_at_unix || session.attempts_remaining == 0 {
            *guard = None;
            return Err(RemoteError::Forbidden("pairing window expired".into()));
        }

        let matches: bool = candidate
            .as_bytes()
            .ct_eq(session.pin.expose().as_bytes())
            .into();

        if matches {
            let profile = session.profile.clone();
            *guard = None;
            Ok(profile)
        } else {
            session.attempts_remaining = session.attempts_remaining.saturating_sub(1);
            if session.attempts_remaining == 0 {
                *guard = None;
            }
            Err(RemoteError::Forbidden("invalid pairing PIN".into()))
        }
    }

    /// Closes any active pairing window immediately.
    pub fn close(&self) {
        let mut guard = self.session.lock().unwrap_or_else(|p| p.into_inner());
        *guard = None;
    }
}

fn generate_pin() -> RedactedString {
    const MODULUS: u32 = 1_000_000;
    const REJECTION_LIMIT: u32 = (u32::MAX / MODULUS) * MODULUS;

    let mut bytes = [0u8; 4];
    let pin_num = loop {
        OsRng.fill_bytes(&mut bytes);
        let candidate = u32::from_le_bytes(bytes);
        if candidate < REJECTION_LIMIT {
            break candidate % MODULUS;
        }
    };
    RedactedString::new(format!("{pin_num:06}"))
}

#[derive(Debug, Clone)]
struct ApprovalTokenEntry {
    request_id: String,
    expires_at_unix: u64,
}

/// Manages single-use, short-lived loopback approval tokens for resolving pending approvals.
#[derive(Debug, Default)]
pub struct LocalApprovalTokens {
    entries: Mutex<HashMap<String, ApprovalTokenEntry>>,
}

impl LocalApprovalTokens {
    /// Creates an empty `LocalApprovalTokens` registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Issues a 256-bit random single-use approval token for `request_id` valid for `ttl_secs`.
    pub fn issue(&self, request_id: &str, ttl_secs: u64) -> String {
        let raw_token = generate_random_hex(32);
        let token_hash = sha256_hex(raw_token.as_str());
        let now = unix_now();

        let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        entries.retain(|_, entry| entry.expires_at_unix > now);
        entries.insert(
            token_hash,
            ApprovalTokenEntry {
                request_id: request_id.to_string(),
                expires_at_unix: now.saturating_add(ttl_secs),
            },
        );
        raw_token.as_str().to_string()
    }

    /// Returns the associated `request_id` if `token` exists and is not expired, without consuming it.
    #[must_use]
    pub fn peek(&self, token: &str) -> Option<String> {
        let candidate_hash = sha256_hex(token);
        let now = unix_now();

        let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        entries.retain(|_, entry| entry.expires_at_unix > now);

        let mut matched: Option<String> = None;
        for (stored_hash, entry) in entries.iter() {
            if constant_time_eq_hex(stored_hash, &candidate_hash) {
                matched = Some(entry.request_id.clone());
            }
        }
        matched
    }

    /// Atomically verifies and consumes `token`, returning `request_id` once if valid.
    pub fn consume(&self, token: &str) -> Option<String> {
        let candidate_hash = sha256_hex(token);
        let now = unix_now();

        let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        entries.retain(|_, entry| entry.expires_at_unix > now);

        let mut matched_key: Option<String> = None;
        for stored_hash in entries.keys() {
            if constant_time_eq_hex(stored_hash, &candidate_hash) {
                matched_key = Some(stored_hash.clone());
            }
        }

        matched_key
            .and_then(|key| entries.remove(&key))
            .map(|entry| entry.request_id)
    }

    /// Removes all unused approval tokens associated with `request_id`.
    pub fn remove_by_request_id(&self, request_id: &str) -> usize {
        let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        let before = entries.len();
        entries.retain(|_, entry| entry.request_id != request_id);
        before.saturating_sub(entries.len())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn pairing_is_closed_by_default_and_consumes_valid_pin_once() {
        let pm = PairingManager::new();
        assert!(!pm.is_open());
        assert!(pm.active_profile().is_none());
        assert!(pm.verify_pin("123456").is_err());

        let dto = pm.start_pairing("work", Some("https://mcp.example/mcp".into()), 300);
        assert_eq!(dto.pin.expose().len(), 6);
        assert!(dto.pin.expose().chars().all(|c| c.is_ascii_digit()));
        assert!(pm.is_open());
        assert_eq!(pm.active_profile().as_deref(), Some("work"));

        // Redacted debug must never leak PIN
        let debug_str = format!("{pm:?}");
        assert!(!debug_str.contains(dto.pin.expose()));

        // Valid PIN succeeds and closes window (replay rejected)
        let profile = pm.verify_pin(dto.pin.expose()).unwrap();
        assert_eq!(profile, "work");
        assert!(!pm.is_open());
        assert!(pm.active_profile().is_none());
        assert!(pm.verify_pin(dto.pin.expose()).is_err());
    }

    #[test]
    fn three_wrong_pins_lock_out_window_before_ttl() {
        let pm = PairingManager::new();
        let dto = pm.start_pairing("work", None, 300);
        let wrong = if dto.pin.expose() == "000000" {
            "000001"
        } else {
            "000000"
        };

        assert!(pm.verify_pin(wrong).is_err());
        assert!(pm.is_open());
        assert!(pm.verify_pin(wrong).is_err());
        assert!(pm.is_open());
        assert!(pm.verify_pin(wrong).is_err());
        assert!(!pm.is_open());

        // Even the real PIN must now fail
        assert!(pm.verify_pin(dto.pin.expose()).is_err());
    }

    #[test]
    fn expired_pairing_window_is_rejected_and_close_works() {
        let pm = PairingManager::new();
        let dto = pm.start_pairing("work", None, 0);
        assert!(!pm.is_open());
        assert!(pm.active_profile().is_none());
        assert!(pm.verify_pin(dto.pin.expose()).is_err());

        pm.start_pairing("dev", None, 300);
        assert!(pm.is_open());
        pm.close();
        assert!(!pm.is_open());
    }

    #[test]
    fn local_approval_tokens_are_single_use_and_respect_ttl() {
        let tokens = LocalApprovalTokens::new();
        let tok = tokens.issue("req-123", 300);
        assert_eq!(tok.len(), 64);

        assert_eq!(tokens.peek(&tok).as_deref(), Some("req-123"));
        assert_eq!(tokens.peek(&tok).as_deref(), Some("req-123"));
        assert_eq!(tokens.consume(&tok).as_deref(), Some("req-123"));
        assert!(tokens.peek(&tok).is_none());
        assert!(tokens.consume(&tok).is_none());

        let expired = tokens.issue("req-expired", 0);
        assert!(tokens.peek(&expired).is_none());
        assert!(tokens.consume(&expired).is_none());

        let tok_a = tokens.issue("req-cancel", 300);
        let tok_b = tokens.issue("req-keep", 300);
        assert_eq!(tokens.remove_by_request_id("req-cancel"), 1);
        assert!(tokens.peek(&tok_a).is_none());
        assert_eq!(tokens.peek(&tok_b).as_deref(), Some("req-keep"));
    }

    #[test]
    fn restarting_pairing_replaces_previous_window_and_resets_attempts() {
        let pm = PairingManager::new();
        let first = pm.start_pairing("work", None, 300);
        assert!(pm.verify_pin("wrong1").is_err());
        assert!(pm.verify_pin("wrong2").is_err());

        let second = pm.start_pairing("personal", None, 300);
        assert_eq!(pm.active_profile().as_deref(), Some("personal"));
        if first.pin.expose() != second.pin.expose() {
            assert!(pm.verify_pin(first.pin.expose()).is_err());
        }
        assert_eq!(pm.verify_pin(second.pin.expose()).unwrap(), "personal");
        assert!(!pm.is_open());
    }

    #[test]
    fn concurrent_verify_pin_and_local_approval_consume_succeed_exactly_once() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let pm = Arc::new(PairingManager::new());
        let dto = pm.start_pairing("work", None, 300);
        let pin = dto.pin.expose().to_string();

        let threads = 16;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let pm = Arc::clone(&pm);
            let barrier = Arc::clone(&barrier);
            let pin = pin.clone();
            handles.push(thread::spawn(move || {
                barrier.wait();
                pm.verify_pin(&pin).is_ok()
            }));
        }
        let pin_wins: usize = handles
            .into_iter()
            .filter_map(|h| h.join().unwrap().then_some(()))
            .count();
        assert_eq!(pin_wins, 1);
        assert!(!pm.is_open());

        let tokens = Arc::new(LocalApprovalTokens::new());
        let tok = tokens.issue("req-race", 300);
        let barrier2 = Arc::new(Barrier::new(threads));
        let mut handles2 = Vec::with_capacity(threads);
        for _ in 0..threads {
            let tokens = Arc::clone(&tokens);
            let barrier2 = Arc::clone(&barrier2);
            let tok = tok.clone();
            handles2.push(thread::spawn(move || {
                barrier2.wait();
                tokens.consume(&tok).is_some()
            }));
        }
        let tok_wins: usize = handles2
            .into_iter()
            .filter_map(|h| h.join().unwrap().then_some(()))
            .count();
        assert_eq!(tok_wins, 1);
        assert!(tokens.peek(&tok).is_none());
    }
}
