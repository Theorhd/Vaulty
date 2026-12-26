use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::RemoteError;
use crate::state_store::{generate_random_hex, unix_now};

/// Default access token lifetime (15 minutes).
pub const ACCESS_TOKEN_TTL_SECS: u64 = 900;
/// Maximum accepted compact JWT length before decoding or touching the vault.
pub const MAX_JWT_LEN: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    typ: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    crit: Option<Vec<String>>,
}

/// Claims carried by Vaulty's Ed25519-signed OAuth access tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub client_id: String,
    pub profile: String,
    pub jti: String,
    pub iat: u64,
    pub exp: u64,
    #[serde(default)]
    pub epoch: u64,
}

/// Validates basic 3-part dot-separated JWT structure and length cap without touching the vault.
pub fn validate_jwt_structure(token: &str) -> Result<(&str, &str, &str), RemoteError> {
    if token.is_empty() || token.len() > MAX_JWT_LEN {
        return Err(RemoteError::Unauthorized("malformed JWT".into()));
    }
    let mut parts = token.split('.');
    let Some(header_b64) = parts.next() else {
        return Err(RemoteError::Unauthorized("malformed JWT".into()));
    };
    let Some(claims_b64) = parts.next() else {
        return Err(RemoteError::Unauthorized("malformed JWT".into()));
    };
    let Some(sig_b64) = parts.next() else {
        return Err(RemoteError::Unauthorized("malformed JWT".into()));
    };
    if parts.next().is_some()
        || header_b64.is_empty()
        || claims_b64.is_empty()
        || sig_b64.is_empty()
    {
        return Err(RemoteError::Unauthorized("malformed JWT".into()));
    }
    Ok((header_b64, claims_b64, sig_b64))
}

/// Issues a compact RFC 7515 / RFC 8037 EdDSA (`Ed25519`) JWT access token with `epoch = 0`.
///
/// Returns `(token, jti, exp_unix)`.
pub fn issue_access_token(
    seed: &[u8; 32],
    issuer: &str,
    audience: &str,
    client_id: &str,
    profile: &str,
    ttl_secs: u64,
) -> Result<(Zeroizing<String>, String, u64), RemoteError> {
    issue_access_token_with_epoch(seed, issuer, audience, client_id, profile, ttl_secs, 0)
}

/// Issues a compact RFC 7515 / RFC 8037 EdDSA (`Ed25519`) JWT access token bound to `epoch`.
///
/// Returns `(token, jti, exp_unix)`.
pub fn issue_access_token_with_epoch(
    seed: &[u8; 32],
    issuer: &str,
    audience: &str,
    client_id: &str,
    profile: &str,
    ttl_secs: u64,
    epoch: u64,
) -> Result<(Zeroizing<String>, String, u64), RemoteError> {
    let iat = unix_now();
    let exp = iat.saturating_add(ttl_secs);
    let jti = generate_random_hex(16).as_str().to_string();

    let header = JwtHeader {
        alg: "EdDSA".to_string(),
        typ: Some("JWT".to_string()),
        crit: None,
    };
    let claims = JwtClaims {
        iss: issuer.to_string(),
        sub: client_id.to_string(),
        aud: audience.to_string(),
        client_id: client_id.to_string(),
        profile: profile.to_string(),
        jti: jti.clone(),
        iat,
        exp,
        epoch,
    };

    let header_json = serde_json::to_vec(&header)
        .map_err(|err| RemoteError::Internal(format!("failed to encode JWT header: {err}")))?;
    let claims_json = serde_json::to_vec(&claims)
        .map_err(|err| RemoteError::Internal(format!("failed to encode JWT claims: {err}")))?;

    let header_b64 = URL_SAFE_NO_PAD.encode(header_json);
    let claims_b64 = URL_SAFE_NO_PAD.encode(claims_json);
    let signing_input = format!("{header_b64}.{claims_b64}");

    let signing_key = SigningKey::from_bytes(seed);
    let signature = signing_key.sign(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());

    let token = Zeroizing::new(format!("{signing_input}.{sig_b64}"));
    Ok((token, jti, exp))
}

/// Verifies a compact EdDSA (`Ed25519`) JWT using strict Ed25519 signature verification,
/// validating `alg == "EdDSA"`, `typ == "JWT"`, `exp > now_unix`, `iat <= now_unix`,
/// `iat < exp`, `sub == client_id`, `iss`, and `aud`.
pub fn verify_access_token(
    seed: &[u8; 32],
    token: &str,
    expected_issuer: &str,
    expected_audience: &str,
    now_unix: u64,
) -> Result<JwtClaims, RemoteError> {
    let (header_b64, claims_b64, sig_b64) = validate_jwt_structure(token)?;

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| RemoteError::Unauthorized("invalid JWT header encoding".into()))?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| RemoteError::Unauthorized("invalid JWT header".into()))?;
    if header.alg != "EdDSA" {
        return Err(RemoteError::Unauthorized(
            "unsupported JWT algorithm".into(),
        ));
    }
    if header.typ.as_deref() != Some("JWT") {
        return Err(RemoteError::Unauthorized("invalid JWT type header".into()));
    }
    if header.crit.is_some() {
        return Err(RemoteError::Unauthorized(
            "unsupported critical JWT header".into(),
        ));
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| RemoteError::Unauthorized("invalid JWT signature encoding".into()))?;
    let sig_array: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| RemoteError::Unauthorized("invalid JWT signature length".into()))?;
    let signature = Signature::from_bytes(&sig_array);

    let verifying_key = SigningKey::from_bytes(seed).verifying_key();
    let signing_input = format!("{header_b64}.{claims_b64}");
    verifying_key
        .verify_strict(signing_input.as_bytes(), &signature)
        .map_err(|_| RemoteError::Unauthorized("invalid JWT signature".into()))?;

    let claims_bytes = URL_SAFE_NO_PAD
        .decode(claims_b64)
        .map_err(|_| RemoteError::Unauthorized("invalid JWT claims encoding".into()))?;
    let claims: JwtClaims = serde_json::from_slice(&claims_bytes)
        .map_err(|_| RemoteError::Unauthorized("invalid JWT claims".into()))?;

    if claims.iat > now_unix || claims.iat >= claims.exp {
        return Err(RemoteError::Unauthorized("invalid JWT timestamps".into()));
    }
    if claims.exp <= now_unix {
        return Err(RemoteError::Unauthorized("JWT expired".into()));
    }
    if claims.iss != expected_issuer {
        return Err(RemoteError::Unauthorized("invalid JWT issuer".into()));
    }
    if claims.aud != expected_audience {
        return Err(RemoteError::Unauthorized("invalid JWT audience".into()));
    }
    if claims.jti.is_empty()
        || claims.client_id.is_empty()
        || claims.sub.is_empty()
        || claims.sub != claims.client_id
        || claims.profile.is_empty()
    {
        return Err(RemoteError::Unauthorized("incomplete JWT claims".into()));
    }

    Ok(claims)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn test_seed() -> [u8; 32] {
        [0x42; 32]
    }

    #[test]
    fn issue_and_verify_roundtrip() {
        let seed = test_seed();
        let (token, jti, exp) = issue_access_token(
            &seed,
            "https://vaulty.example",
            "https://vaulty.example/mcp",
            "client_1",
            "work",
            ACCESS_TOKEN_TTL_SECS,
        )
        .unwrap();

        assert_eq!(token.split('.').count(), 3);
        assert!(!jti.is_empty());

        let claims = verify_access_token(
            &seed,
            token.as_str(),
            "https://vaulty.example",
            "https://vaulty.example/mcp",
            exp - 1,
        )
        .unwrap();

        assert_eq!(claims.iss, "https://vaulty.example");
        assert_eq!(claims.sub, "client_1");
        assert_eq!(claims.aud, "https://vaulty.example/mcp");
        assert_eq!(claims.client_id, "client_1");
        assert_eq!(claims.profile, "work");
        assert_eq!(claims.jti, jti);
        assert_eq!(claims.exp, exp);
    }

    #[test]
    fn rejects_expired_token() {
        let seed = test_seed();
        let (token, _, exp) = issue_access_token(
            &seed,
            "https://vaulty.example",
            "https://vaulty.example/mcp",
            "client_1",
            "work",
            60,
        )
        .unwrap();

        assert!(verify_access_token(
            &seed,
            token.as_str(),
            "https://vaulty.example",
            "https://vaulty.example/mcp",
            exp,
        )
        .is_err());

        assert!(verify_access_token(
            &seed,
            token.as_str(),
            "https://vaulty.example",
            "https://vaulty.example/mcp",
            exp + 10,
        )
        .is_err());
    }

    #[test]
    fn rejects_tampered_payload_wrong_seed_wrong_issuer_audience_and_non_eddsa_alg() {
        let seed = test_seed();
        let (token, _, exp) = issue_access_token(
            &seed,
            "https://vaulty.example",
            "https://vaulty.example/mcp",
            "client_1",
            "work",
            ACCESS_TOKEN_TTL_SECS,
        )
        .unwrap();

        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);

        // Tampered payload
        let mut payload_bytes = URL_SAFE_NO_PAD.decode(parts[1]).unwrap();
        let mut claims: JwtClaims = serde_json::from_slice(&payload_bytes).unwrap();
        claims.profile = "admin".into();
        payload_bytes = serde_json::to_vec(&claims).unwrap();
        let tampered_payload = URL_SAFE_NO_PAD.encode(&payload_bytes);
        let tampered = format!("{}.{}.{}", parts[0], tampered_payload, parts[2]);
        assert!(verify_access_token(
            &seed,
            &tampered,
            "https://vaulty.example",
            "https://vaulty.example/mcp",
            exp - 10,
        )
        .is_err());

        // Wrong seed
        let wrong_seed = [0x99; 32];
        assert!(verify_access_token(
            &wrong_seed,
            token.as_str(),
            "https://vaulty.example",
            "https://vaulty.example/mcp",
            exp - 10,
        )
        .is_err());

        // Wrong issuer
        assert!(verify_access_token(
            &seed,
            token.as_str(),
            "https://other.example",
            "https://vaulty.example/mcp",
            exp - 10,
        )
        .is_err());

        // Wrong audience
        assert!(verify_access_token(
            &seed,
            token.as_str(),
            "https://vaulty.example",
            "https://other.example/mcp",
            exp - 10,
        )
        .is_err());

        // Non-EdDSA algorithm header
        let hs_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let forged_alg = format!("{}.{}.{}", hs_header, parts[1], parts[2]);
        assert!(verify_access_token(
            &seed,
            &forged_alg,
            "https://vaulty.example",
            "https://vaulty.example/mcp",
            exp - 10,
        )
        .is_err());

        let none_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
        let none_alg = format!("{}.{}.", none_header, parts[1]);
        assert!(verify_access_token(
            &seed,
            &none_alg,
            "https://vaulty.example",
            "https://vaulty.example/mcp",
            exp - 10,
        )
        .is_err());

        let crit_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","crit":["exp"]}"#);
        let crit_tok = format!("{}.{}.{}", crit_header, parts[1], parts[2]);
        assert!(verify_access_token(
            &seed,
            &crit_tok,
            "https://vaulty.example",
            "https://vaulty.example/mcp",
            exp - 10,
        )
        .is_err());

        for malformed in ["not-a-jwt", "a.b", "a.b.c.d", "a..c", ".b.c"] {
            assert!(verify_access_token(
                &seed,
                malformed,
                "https://vaulty.example",
                "https://vaulty.example/mcp",
                exp - 10,
            )
            .is_err());
        }

        let oversized = format!("{}.{}.{}", "a".repeat(2048), "b".repeat(2048), "c");
        assert!(validate_jwt_structure(&oversized).is_err());
    }

    fn sign_custom_jwt(seed: &[u8; 32], header_json: &[u8], claims: &JwtClaims) -> String {
        let header_b64 = URL_SAFE_NO_PAD.encode(header_json);
        let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
        let signing_input = format!("{header_b64}.{claims_b64}");
        let sig = SigningKey::from_bytes(seed).sign(signing_input.as_bytes());
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
    }

    #[test]
    fn rejects_wrong_typ_empty_sub_mismatched_sub_and_invalid_iat_exp() {
        let seed = test_seed();
        let now = unix_now();
        let base_claims = JwtClaims {
            iss: "https://vaulty.example".into(),
            sub: "client_1".into(),
            aud: "https://vaulty.example/mcp".into(),
            client_id: "client_1".into(),
            profile: "work".into(),
            jti: "jti-1".into(),
            iat: now,
            exp: now + 900,
            epoch: 0,
        };

        // Missing typ header
        let missing_typ = sign_custom_jwt(&seed, br#"{"alg":"EdDSA"}"#, &base_claims);
        assert!(verify_access_token(
            &seed,
            &missing_typ,
            "https://vaulty.example",
            "https://vaulty.example/mcp",
            now,
        )
        .is_err());

        // Wrong typ header
        let wrong_typ = sign_custom_jwt(&seed, br#"{"alg":"EdDSA","typ":"at+jwt"}"#, &base_claims);
        assert!(verify_access_token(
            &seed,
            &wrong_typ,
            "https://vaulty.example",
            "https://vaulty.example/mcp",
            now,
        )
        .is_err());

        // Empty sub
        let mut empty_sub = base_claims.clone();
        empty_sub.sub = String::new();
        let tok = sign_custom_jwt(&seed, br#"{"alg":"EdDSA","typ":"JWT"}"#, &empty_sub);
        assert!(verify_access_token(
            &seed,
            &tok,
            "https://vaulty.example",
            "https://vaulty.example/mcp",
            now,
        )
        .is_err());

        // Mismatched sub != client_id
        let mut bad_sub = base_claims.clone();
        bad_sub.sub = "other_client".into();
        let tok = sign_custom_jwt(&seed, br#"{"alg":"EdDSA","typ":"JWT"}"#, &bad_sub);
        assert!(verify_access_token(
            &seed,
            &tok,
            "https://vaulty.example",
            "https://vaulty.example/mcp",
            now,
        )
        .is_err());

        // iat > now
        let mut future_iat = base_claims.clone();
        future_iat.iat = now + 10;
        future_iat.exp = now + 900;
        let tok = sign_custom_jwt(&seed, br#"{"alg":"EdDSA","typ":"JWT"}"#, &future_iat);
        assert!(verify_access_token(
            &seed,
            &tok,
            "https://vaulty.example",
            "https://vaulty.example/mcp",
            now,
        )
        .is_err());

        // iat >= exp
        let mut inverted = base_claims;
        inverted.iat = now;
        inverted.exp = now;
        let tok = sign_custom_jwt(&seed, br#"{"alg":"EdDSA","typ":"JWT"}"#, &inverted);
        assert!(verify_access_token(
            &seed,
            &tok,
            "https://vaulty.example",
            "https://vaulty.example/mcp",
            now,
        )
        .is_err());
    }
}
