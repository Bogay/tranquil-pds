use axum::{
    Json,
    extract::State,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use subtle::ConstantTimeEq;
use tracing::{error, info, warn};
use tranquil_db_traits::CommsChannel;
use tranquil_pds::api::error::ApiError;
use tranquil_pds::api::{EmailUpdateStatusOutput, InUseOutput, VerifiedResponse};
use tranquil_pds::auth::{Auth, NotTakendown};
use tranquil_pds::oauth::scopes::{AccountAction, AccountAttr};
use tranquil_pds::rate_limit::{RateLimited, VerificationCheckLimit};
use tranquil_pds::state::AppState;
use tranquil_pds::types::AtIdentifier;

use tranquil_accounts::email_update::{EMAIL_UPDATE_TTL, get_pending_email_update, hash_token};

#[derive(Deserialize)]
pub struct CheckEmailVerifiedInput {
    pub identifier: AtIdentifier,
}

pub async fn check_email_verified(
    State(state): State<AppState>,
    _rate_limit: RateLimited<VerificationCheckLimit>,
    Json(input): Json<CheckEmailVerifiedInput>,
) -> Result<Json<VerifiedResponse>, ApiError> {
    let verified = state
        .repos
        .user
        .check_email_verified_by_identifier(&input.identifier)
        .await
        .map_err(|e| {
            error!("DB error checking email verified: {:?}", e);
            ApiError::InternalError(None)
        })?
        .ok_or(ApiError::AccountNotFound)?;

    Ok(Json(VerifiedResponse { verified }))
}

#[derive(Deserialize)]
pub struct CheckChannelVerifiedInput {
    pub did: tranquil_pds::types::Did,
    pub channel: CommsChannel,
}

pub async fn check_channel_verified(
    State(state): State<AppState>,
    _rate_limit: RateLimited<VerificationCheckLimit>,
    Json(input): Json<CheckChannelVerifiedInput>,
) -> Result<Json<VerifiedResponse>, ApiError> {
    let verified = state
        .repos
        .user
        .check_channel_verified_by_did(&input.did, input.channel)
        .await
        .map_err(|e| {
            error!("DB error checking channel verified: {:?}", e);
            ApiError::InternalError(None)
        })?
        .ok_or(ApiError::AccountNotFound)?;

    Ok(Json(VerifiedResponse { verified }))
}

#[derive(Deserialize)]
pub struct AuthorizeEmailUpdateQuery {
    pub token: String,
}

pub async fn authorize_email_update(
    State(state): State<AppState>,
    _rate_limit: RateLimited<VerificationCheckLimit>,
    axum::extract::Query(query): axum::extract::Query<AuthorizeEmailUpdateQuery>,
) -> Response {
    let verified = tranquil_pds::auth::verification_token::verify_token_signature(&query.token);

    let token_data = match verified {
        Ok(data) => data,
        Err(tranquil_pds::auth::verification_token::VerifyError::Expired) => {
            warn!("authorize_email_update: token expired");
            return ApiError::ExpiredToken(None).into_response();
        }
        Err(e) => {
            warn!("authorize_email_update: token verification failed: {:?}", e);
            return ApiError::InvalidToken(None).into_response();
        }
    };

    if token_data.purpose
        != tranquil_pds::auth::verification_token::VerificationPurpose::ChannelUpdate
    {
        warn!(
            "authorize_email_update: wrong purpose: {:?}",
            token_data.purpose
        );
        return ApiError::InvalidToken(None).into_response();
    }
    if token_data.channel != CommsChannel::Email {
        warn!(
            "authorize_email_update: wrong channel: {:?}",
            token_data.channel
        );
        return ApiError::InvalidToken(None).into_response();
    }

    let did = token_data.did;
    info!("authorize_email_update: token valid for did={}", did);

    let cache_key = tranquil_pds::cache_keys::email_update_key(&did);
    let mut pending = match get_pending_email_update(state.cache.as_ref(), &did).await {
        Some(p) => p,
        None => {
            warn!(
                "authorize_email_update: no pending email update in cache for did={}",
                did
            );
            return ApiError::InvalidRequest("No pending email update found".into())
                .into_response();
        }
    };

    let token_hash = hash_token(&query.token);
    if pending
        .token_hash
        .as_bytes()
        .ct_eq(token_hash.as_bytes())
        .unwrap_u8()
        != 1
    {
        warn!("authorize_email_update: token hash mismatch");
        return ApiError::InvalidToken(None).into_response();
    }

    pending.authorized = true;
    if let Ok(json) = serde_json::to_string(&pending)
        && let Err(e) = state.cache.set(&cache_key, &json, EMAIL_UPDATE_TTL).await
    {
        warn!("Failed to update pending email authorization: {:?}", e);
        return ApiError::InternalError(None).into_response();
    }

    info!(did = %did, "Email update authorized via link click");

    let hostname = &tranquil_config::get().server.hostname;
    let redirect_url = format!(
        "https://{}/app/verify?type=email-authorize-success",
        hostname
    );

    axum::response::Redirect::to(&redirect_url).into_response()
}

pub async fn check_email_update_status(
    State(state): State<AppState>,
    _rate_limit: RateLimited<VerificationCheckLimit>,
    auth: Auth<NotTakendown>,
) -> Result<Json<EmailUpdateStatusOutput>, ApiError> {
    auth.check_account_scope(AccountAttr::Email, AccountAction::Read)?;

    let pending = match get_pending_email_update(state.cache.as_ref(), &auth.did).await {
        Some(p) => p,
        None => {
            return Ok(Json(EmailUpdateStatusOutput {
                pending: false,
                authorized: false,
                new_email: None,
            }));
        }
    };

    Ok(Json(EmailUpdateStatusOutput {
        pending: true,
        authorized: pending.authorized,
        new_email: Some(pending.new_email),
    }))
}

#[derive(Deserialize)]
pub struct CheckEmailInUseInput {
    pub email: String,
}

pub async fn check_email_in_use(
    State(state): State<AppState>,
    _rate_limit: RateLimited<VerificationCheckLimit>,
    Json(input): Json<CheckEmailInUseInput>,
) -> Result<Json<InUseOutput>, ApiError> {
    let raw = input.email.trim();
    let email = tranquil_types::EmailAddress::new(raw).map_err(|_| {
        ApiError::InvalidRequest(
            if raw.is_empty() {
                "Email is required"
            } else {
                "Invalid email address"
            }
            .into(),
        )
    })?;

    let count = state
        .repos
        .user
        .count_accounts_by_email(email.as_str())
        .await
        .map_err(|e| {
            error!("DB error checking email usage: {:?}", e);
            ApiError::InternalError(None)
        })?;

    Ok(Json(InUseOutput { in_use: count > 0 }))
}
