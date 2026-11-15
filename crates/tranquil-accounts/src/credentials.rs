use bcrypt::hash;
use chrono::{DateTime, Utc};
use tracing::error;
use tranquil_db_traits::SessionRepository;
use tranquil_pds::api::error::{ApiError, DbResultExt};
use tranquil_pds::oauth::scopes::ScopeSet;
use tranquil_pds::types::{Did, PasswordHash};

#[cfg(not(feature = "low-bcrypt-cost"))]
const PASSWORD_HASH_COST: u32 = bcrypt::DEFAULT_COST;
// Use a lower bcrypt cost in tests.
#[cfg(feature = "low-bcrypt-cost")]
const PASSWORD_HASH_COST: u32 = 4;

pub enum CredentialMatch {
    MainPassword,
    AppPassword {
        name: String,
        scopes: Option<ScopeSet>,
        controller_did: Option<Did>,
    },
}

pub async fn verify_credential(
    session_repo: &dyn SessionRepository,
    user_id: uuid::Uuid,
    password: &str,
    password_hash: Option<&PasswordHash>,
) -> Result<Option<CredentialMatch>, ApiError> {
    let main_valid = password_hash
        .map(|h| tranquil_pds::auth::verify_password(password, h))
        .unwrap_or(false);
    if main_valid {
        return Ok(Some(CredentialMatch::MainPassword));
    }
    let app_passwords = session_repo
        .get_app_passwords_for_login(user_id)
        .await
        .log_db_err("loading app passwords")?;
    Ok(app_passwords
        .into_iter()
        .find(|app| tranquil_pds::auth::verify_password(password, &app.password_hash))
        .map(|app| {
            let scopes = app.scopes.unwrap_or_else(|| {
                tranquil_pds::auth::legacy_session_scopes(app.privilege.is_privileged())
            });
            CredentialMatch::AppPassword {
                name: app.name,
                scopes: Some(scopes),
                controller_did: app.created_by_controller_did,
            }
        }))
}

pub fn hash_or_internal_error(value: &str) -> Result<PasswordHash, ApiError> {
    bcrypt::hash(value, PASSWORD_HASH_COST)
        .map(PasswordHash::new)
        .map_err(|e| {
            error!("Bcrypt hash error: {:?}", e);
            ApiError::InternalError(None)
        })
}

pub async fn hash_password_async(password: &str) -> Result<PasswordHash, ApiError> {
    let password = password.to_string();
    tokio::task::spawn_blocking(move || hash(password, PASSWORD_HASH_COST))
        .await
        .map_err(|e| {
            error!("Failed to spawn blocking task: {:?}", e);
            ApiError::InternalError(None)
        })?
        .map(PasswordHash::new)
        .map_err(|e| {
            error!("Failed to hash password: {:?}", e);
            ApiError::InternalError(None)
        })
}

pub fn validate_token_hash(
    expires_at: Option<DateTime<Utc>>,
    stored_hash: &str,
    input_token: &str,
    expired_err: ApiError,
    invalid_err: ApiError,
) -> Result<(), ApiError> {
    match expires_at {
        Some(exp) if exp < Utc::now() => Err(expired_err),
        _ => match bcrypt::verify(input_token, stored_hash).unwrap_or(false) {
            true => Ok(()),
            false => Err(invalid_err),
        },
    }
}
