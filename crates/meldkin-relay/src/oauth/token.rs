//! OAuth 2.1 Token endpoint (`POST /oauth/token`) with PKCE S256 & JWT issuance.

use axum::extract::State;
use axum::http::StatusCode;
use axum::{Form, Json};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::{
    decode, decode_header, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation,
};
use rand::RngCore;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::oauth::OAuthState;
use crate::store::sqlite::{now_unix_secs, RefreshTokenRecord};

/// Access Token JWT lifetime (30 minutes).
pub const ACCESS_TOKEN_TTL_SECS: i64 = 30 * 60;
/// Refresh Token lifetime (30 days).
pub const REFRESH_TOKEN_TTL_SECS: i64 = 30 * 24 * 60 * 60;

/// JWT claims embedded in Meldkin MCP access tokens.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessTokenClaims {
    pub iss: String,
    pub sub: String,
    pub dev: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dev_gens: Vec<(String, i64)>,
    pub scope: String,
    pub roots: Vec<String>,
    pub aud: String,
    pub exp: usize,
}

impl AccessTokenClaims {
    /// Returns the explicit authorized device list (`devs`), or `[dev]` for single-device tokens.
    pub fn authorized_devices(&self) -> Vec<&str> {
        if self.devs.is_empty() {
            vec![self.dev.as_str()]
        } else {
            self.devs.iter().map(String::as_str).collect()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct TokenRequest {
    pub grant_type: String,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub redirect_uri: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub code_verifier: Option<String>,
    #[serde(default)]
    pub refresh_token: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: i64,
    pub refresh_token: String,
    pub scope: String,
}

/// Verifies PKCE S256 (`BASE64URL(SHA256(code_verifier)) == code_challenge`) in constant time.
pub fn verify_pkce_s256(code_verifier: &str, expected_challenge: &str) -> bool {
    if code_verifier.is_empty() || expected_challenge.is_empty() {
        return false;
    }
    let digest = Sha256::digest(code_verifier.as_bytes());
    let computed = URL_SAFE_NO_PAD.encode(digest);
    computed.len() == expected_challenge.len()
        && bool::from(computed.as_bytes().ct_eq(expected_challenge.as_bytes()))
}

/// Signs an HS256 JWT access token with `iss`, `sub`, `dev`, `scope`, `roots`, `aud`, `exp`.
pub fn sign_access_token(
    secret: &str,
    base_url: &str,
    user_id: &str,
    device_id: &str,
    scope: &str,
    roots: Vec<String>,
) -> Result<String, jsonwebtoken::errors::Error> {
    sign_access_token_with_devices(secret, base_url, user_id, device_id, vec![], scope, roots)
}

/// Signs an HS256 JWT access token with an explicit authorized device allowlist (`devs`).
pub fn sign_access_token_with_devices(
    secret: &str,
    base_url: &str,
    user_id: &str,
    device_id: &str,
    allowed_devices: Vec<String>,
    scope: &str,
    roots: Vec<String>,
) -> Result<String, jsonwebtoken::errors::Error> {
    sign_access_token_with_device_gens(
        secret,
        base_url,
        user_id,
        device_id,
        allowed_devices,
        vec![],
        scope,
        roots,
    )
}

fn decode_seed_override(raw: &str) -> Option<[u8; 32]> {
    use base64::Engine as _;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .ok()?;
    if decoded.len() != 32 {
        return None;
    }
    let mut seed = [0_u8; 32];
    seed.copy_from_slice(&decoded);
    Some(seed)
}

fn ed25519_seed_with_override(secret: &str, seed_override: Option<&str>) -> [u8; 32] {
    if let Some(override_raw) = seed_override {
        if let Some(seed) = decode_seed_override(override_raw) {
            return seed;
        }
    }
    // Existing derivation when no valid override is provided.
    let digest = Sha256::digest(format!("meldkin-ed25519-access-v1|{secret}").as_bytes());
    let mut seed = [0_u8; 32];
    seed.copy_from_slice(&digest);
    seed
}

fn ed25519_seed(secret: &str) -> [u8; 32] {
    let value = std::env::var("MELDKIN_JWT_ED25519_SEED").ok();
    ed25519_seed_with_override(secret, value.as_deref())
}

fn ed25519_public_and_kid(secret: &str) -> Result<([u8; 32], String), jsonwebtoken::errors::Error> {
    let seed = ed25519_seed(secret);
    let keypair = Ed25519KeyPair::from_seed_unchecked(&seed).map_err(|_| {
        jsonwebtoken::errors::Error::from(jsonwebtoken::errors::ErrorKind::InvalidKeyFormat)
    })?;
    let public_key: [u8; 32] = keypair.public_key().as_ref().try_into().map_err(|_| {
        jsonwebtoken::errors::Error::from(jsonwebtoken::errors::ErrorKind::InvalidKeyFormat)
    })?;
    let kid_digest = Sha256::digest(public_key);
    let kid = URL_SAFE_NO_PAD
        .encode(kid_digest)
        .chars()
        .take(16)
        .collect();
    Ok((public_key, kid))
}

/// Returns the JWKS document containing the Ed25519 public key derived from `secret`.
pub fn jwks_json(secret: &str) -> Value {
    let Ok((public_key, kid)) = ed25519_public_and_kid(secret) else {
        return json!({ "keys": [] });
    };
    json!({
        "keys": [{
            "kty": "OKP",
            "crv": "Ed25519",
            "alg": "EdDSA",
            "use": "sig",
            "kid": kid,
            "x": URL_SAFE_NO_PAD.encode(public_key),
        }]
    })
}

/// Signs an EdDSA (Ed25519) JWT access token with an explicit allowlist (`devs`) and per-device `oauth_gen`.
#[allow(clippy::too_many_arguments)]
pub fn sign_access_token_with_device_gens(
    secret: &str,
    base_url: &str,
    user_id: &str,
    device_id: &str,
    allowed_devices: Vec<String>,
    dev_gens: Vec<(String, i64)>,
    scope: &str,
    roots: Vec<String>,
) -> Result<String, jsonwebtoken::errors::Error> {
    const PKCS8_PREFIX: [u8; 16] = [
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    let base = base_url.trim_end_matches('/');
    let exp = (now_unix_secs() + ACCESS_TOKEN_TTL_SECS) as usize;
    let claims = AccessTokenClaims {
        iss: base.to_owned(),
        sub: user_id.to_owned(),
        dev: device_id.to_owned(),
        devs: allowed_devices,
        dev_gens,
        scope: scope.to_owned(),
        roots,
        aud: format!("{base}/mcp"),
        exp,
    };
    let seed = ed25519_seed(secret);
    let (_, kid) = ed25519_public_and_kid(secret)?;
    let mut hdr = Header::new(Algorithm::EdDSA);
    hdr.kid = Some(kid);

    let mut der = Vec::with_capacity(PKCS8_PREFIX.len() + seed.len());
    der.extend_from_slice(&PKCS8_PREFIX);
    der.extend_from_slice(&seed);
    encode(&hdr, &claims, &EncodingKey::from_ed_der(&der))
}

/// Verifies an EdDSA (or legacy HS256) JWT access token against `iss` and `aud = "{base_url}/mcp"`.
pub fn verify_access_token(
    secret: &str,
    base_url: &str,
    token: &str,
) -> Result<AccessTokenClaims, jsonwebtoken::errors::Error> {
    let base = base_url.trim_end_matches('/');
    let header = decode_header(token)?;

    if header.alg == Algorithm::HS256 {
        let mut validation = Validation::new(Algorithm::HS256);
        validation.set_issuer(&[base]);
        validation.set_audience(&[format!("{base}/mcp")]);
        validation.leeway = 5;

        let data = decode::<AccessTokenClaims>(
            token,
            &DecodingKey::from_secret(secret.as_bytes()),
            &validation,
        )?;
        return Ok(data.claims);
    }

    let (public_key, _) = ed25519_public_and_kid(secret)?;

    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.set_issuer(&[base]);
    validation.set_audience(&[format!("{base}/mcp")]);
    validation.leeway = 5;

    let data =
        decode::<AccessTokenClaims>(token, &DecodingKey::from_ed_der(&public_key), &validation)?;
    Ok(data.claims)
}

/// `POST /oauth/token` handler supporting `authorization_code` and `refresh_token`.
pub async fn post_token(
    State(state): State<OAuthState>,
    Form(req): Form<TokenRequest>,
) -> Result<Json<TokenResponse>, (StatusCode, Json<Value>)> {
    match req.grant_type.as_str() {
        "authorization_code" => handle_authorization_code(&state, req),
        "refresh_token" => handle_refresh_token(&state, req),
        _ => Err(oauth_err(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "supported grant_types: authorization_code, refresh_token",
        )),
    }
}

fn handle_authorization_code(
    state: &OAuthState,
    req: TokenRequest,
) -> Result<Json<TokenResponse>, (StatusCode, Json<Value>)> {
    let code = req.code.as_deref().unwrap_or_default();
    let client_id = req.client_id.as_deref().unwrap_or_default();
    let redirect_uri = req.redirect_uri.as_deref().unwrap_or_default();
    let code_verifier = req.code_verifier.as_deref().unwrap_or_default();

    if code.is_empty()
        || client_id.is_empty()
        || redirect_uri.is_empty()
        || code_verifier.is_empty()
    {
        return Err(oauth_err(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "code, client_id, redirect_uri, and code_verifier are required",
        ));
    }

    let consumed = state
        .store
        .consume_auth_code(code, client_id, redirect_uri)
        .map_err(|_| {
            oauth_err(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "invalid, expired, or already used authorization code",
            )
        })?;

    if !verify_pkce_s256(code_verifier, &consumed.code_challenge) {
        return Err(oauth_err(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "PKCE verification failed",
        ));
    }

    let requested_devices = if consumed.allowed_devices.is_empty() {
        vec![consumed.device_id.clone()]
    } else {
        consumed.allowed_devices.clone()
    };
    let active_gens = state
        .store
        .active_device_oauth_gens(&consumed.user_id)
        .map_err(|_| {
            oauth_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "failed to verify authorized devices",
            )
        })?;
    let active_devices: Vec<String> = requested_devices
        .into_iter()
        .filter(|d| {
            let Some(&cur_gen) = active_gens.get(d) else {
                return false;
            };
            consumed
                .allowed_device_gens
                .iter()
                .find(|(id, _)| id == d)
                .is_some_and(|(_, expected_gen)| cur_gen == *expected_gen)
        })
        .collect();
    if !active_devices.iter().any(|d| d == &consumed.device_id) {
        return Err(oauth_err(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "authorized device has been revoked or requires re-authorization",
        ));
    }
    let dev_gens: Vec<(String, i64)> = active_devices
        .iter()
        .filter_map(|d| active_gens.get(d).map(|&g| (d.clone(), g)))
        .collect();
    let token_devs = if active_devices.len() > 1 || !consumed.allowed_devices.is_empty() {
        active_devices.clone()
    } else {
        vec![]
    };

    let refresh_token = generate_random_token();
    state
        .store
        .create_refresh_token(
            &refresh_token,
            &RefreshTokenRecord {
                client_id: consumed.client_id,
                user_id: consumed.user_id.clone(),
                device_id: consumed.device_id.clone(),
                allowed_devices: token_devs.clone(),
                allowed_device_gens: dev_gens.clone(),
                scope: consumed.scope.clone(),
                allowed_roots: consumed.allowed_roots.clone(),
            },
            REFRESH_TOKEN_TTL_SECS,
        )
        .map_err(|_| {
            oauth_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "failed to persist refresh token",
            )
        })?;

    let access_token = sign_access_token_with_device_gens(
        &state.config.jwt_secret,
        &state.config.public_base_url,
        &consumed.user_id,
        &consumed.device_id,
        token_devs,
        dev_gens,
        &consumed.scope,
        consumed.allowed_roots,
    )
    .map_err(|_| {
        oauth_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "failed to sign access token",
        )
    })?;

    Ok(Json(TokenResponse {
        access_token,
        token_type: "Bearer",
        expires_in: ACCESS_TOKEN_TTL_SECS,
        refresh_token,
        scope: consumed.scope,
    }))
}

fn handle_refresh_token(
    state: &OAuthState,
    req: TokenRequest,
) -> Result<Json<TokenResponse>, (StatusCode, Json<Value>)> {
    let old_refresh = req.refresh_token.as_deref().unwrap_or_default();
    let client_id = req.client_id.as_deref().unwrap_or_default();
    if old_refresh.is_empty() || client_id.is_empty() {
        return Err(oauth_err(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "refresh_token and client_id are required",
        ));
    }

    let new_refresh = generate_random_token();
    let rotated = state
        .store
        .rotate_refresh_token(old_refresh, &new_refresh, client_id, REFRESH_TOKEN_TTL_SECS)
        .map_err(|_| {
            oauth_err(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "invalid, expired, or revoked refresh token",
            )
        })?;

    let requested_devices = if rotated.allowed_devices.is_empty() {
        vec![rotated.device_id.clone()]
    } else {
        rotated.allowed_devices.clone()
    };
    let active_gens = state
        .store
        .active_device_oauth_gens(&rotated.user_id)
        .map_err(|_| {
            oauth_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "failed to verify authorized devices",
            )
        })?;
    let active_devices: Vec<String> = requested_devices
        .into_iter()
        .filter(|d| {
            let Some(&cur_gen) = active_gens.get(d) else {
                return false;
            };
            rotated
                .allowed_device_gens
                .iter()
                .find(|(id, _)| id == d)
                .is_some_and(|(_, expected_gen)| cur_gen == *expected_gen)
        })
        .collect();
    if !active_devices.iter().any(|d| d == &rotated.device_id) {
        return Err(oauth_err(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "authorized device has been revoked or requires re-authorization",
        ));
    }
    let dev_gens: Vec<(String, i64)> = active_devices
        .iter()
        .filter_map(|d| active_gens.get(d).map(|&g| (d.clone(), g)))
        .collect();
    let token_devs = if active_devices.len() > 1 || !rotated.allowed_devices.is_empty() {
        active_devices
    } else {
        vec![]
    };

    let access_token = sign_access_token_with_device_gens(
        &state.config.jwt_secret,
        &state.config.public_base_url,
        &rotated.user_id,
        &rotated.device_id,
        token_devs,
        dev_gens,
        &rotated.scope,
        rotated.allowed_roots,
    )
    .map_err(|_| {
        oauth_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "failed to sign access token",
        )
    })?;

    Ok(Json(TokenResponse {
        access_token,
        token_type: "Bearer",
        expires_in: ACCESS_TOKEN_TTL_SECS,
        refresh_token: new_refresh,
        scope: rotated.scope,
    }))
}

fn generate_random_token() -> String {
    let mut bytes = [0_u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn oauth_err(status: StatusCode, error: &str, description: &str) -> (StatusCode, Json<Value>) {
    (
        status,
        Json(json!({ "error": error, "error_description": description })),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_and_jwt_round_trip() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let digest = Sha256::digest(verifier.as_bytes());
        let challenge = URL_SAFE_NO_PAD.encode(digest);

        assert!(verify_pkce_s256(verifier, &challenge));
        assert!(!verify_pkce_s256("wrong-verifier", &challenge));

        let jwt = sign_access_token(
            "super-secret-jwt-key",
            "https://mcp.meldkin.com",
            "user-1",
            "dev-1",
            "mcp:read",
            vec!["repo-a".to_owned()],
        )
        .expect("sign");

        let claims = verify_access_token("super-secret-jwt-key", "https://mcp.meldkin.com", &jwt)
            .expect("verify");
        assert_eq!(claims.sub, "user-1");
        assert_eq!(claims.dev, "dev-1");
        assert_eq!(claims.roots, vec!["repo-a"]);
        assert_eq!(claims.aud, "https://mcp.meldkin.com/mcp");
    }

    #[test]
    fn eddsa_token_header_jwks_tamper_and_hs256_compat() {
        let secret = "test-jwt-secret-1";
        let base_url = "https://mcp.meldkin.com";

        let jwt = sign_access_token(
            secret,
            base_url,
            "user-1",
            "dev-1",
            "mcp:read",
            vec!["repo-a".to_owned()],
        )
        .expect("sign");

        let hdr = decode_header(&jwt).expect("header");
        assert_eq!(hdr.alg, Algorithm::EdDSA);
        let kid = hdr.kid.expect("kid present");

        let claims = verify_access_token(secret, base_url, &jwt).expect("verify eddsa");
        assert_eq!(claims.sub, "user-1");

        let jwks = jwks_json(secret);
        let key = &jwks["keys"][0];
        assert_eq!(key["kty"], "OKP");
        assert_eq!(key["crv"], "Ed25519");
        assert_eq!(key["alg"], "EdDSA");
        assert_eq!(key["use"], "sig");
        assert_eq!(key["kid"], kid);
        assert!(key["x"].as_str().is_some_and(|x| !x.is_empty()));

        // Tamper one character in the signature segment.
        let mut chars: Vec<char> = jwt.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == 'a' { 'b' } else { 'a' };
        let tampered: String = chars.into_iter().collect();
        assert!(verify_access_token(secret, base_url, &tampered).is_err());

        // Legacy HS256 token still verifies for backward compatibility.
        let legacy_claims = AccessTokenClaims {
            iss: base_url.to_owned(),
            sub: "user-legacy".to_owned(),
            dev: "dev-legacy".to_owned(),
            devs: vec![],
            dev_gens: vec![],
            scope: "mcp:read".to_owned(),
            roots: vec![],
            aud: format!("{base_url}/mcp"),
            exp: (now_unix_secs() + ACCESS_TOKEN_TTL_SECS) as usize,
        };
        let legacy_jwt = encode(
            &Header::new(Algorithm::HS256),
            &legacy_claims,
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .expect("sign legacy");
        let verified_legacy =
            verify_access_token(secret, base_url, &legacy_jwt).expect("verify hs256");
        assert_eq!(verified_legacy.sub, "user-legacy");
    }

    #[test]
    fn ed25519_seed_override_uses_base64_seed() {
        let seed = ed25519_seed_with_override(
            "test-secret",
            Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
        );
        assert_eq!(seed, [0_u8; 32]);

        let derived = ed25519_seed_with_override("test-secret", None);
        assert_ne!(seed, derived);

        assert_eq!(
            ed25519_seed_with_override("test-secret", Some("not-base64!!")),
            derived
        );
        assert_eq!(
            ed25519_seed_with_override("test-secret", Some("AAAA")),
            derived
        );
    }
}
